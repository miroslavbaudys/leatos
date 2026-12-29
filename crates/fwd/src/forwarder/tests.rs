use super::*;
use crate::wire::test_util::*;
use crate::wire::{ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, TCP_ACK, TCP_SYN};
use alloc::vec;

const LAN_MAC: Mac = [2, 0, 0, 0, 0, 2];
const WAN_MAC: Mac = [2, 0, 0, 0, 0, 1];
const ROUTER_LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const ROUTER_WAN: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const GW: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 100);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const WAN: IfIndex = 0;
const LAN: IfIndex = 1;

fn router() -> Forwarder {
    let mut fw = Forwarder::new(1000, 42);
    fw.add_interface(Interface {
        mac: WAN_MAC,
        addr: Some((ROUTER_WAN, 24)),
        role: Role::Wan,
        zone: 0,
    });
    fw.add_interface(Interface {
        mac: LAN_MAC,
        addr: Some((ROUTER_LAN, 24)),
        role: Role::Lan,
        zone: 1,
    });
    fw.set_default_route(Some((WAN, GW)));
    fw
}

fn to(mac: Mac, mut f: Vec<u8>) -> Vec<u8> {
    f[0..6].copy_from_slice(&mac);
    f.resize(f.len() + 64, 0); // tailroom
    f
}

fn run(fw: &mut Forwarder, now: u64, ifx: IfIndex, f: &mut [u8]) -> Verdict {
    let len = f.len() - 64;
    fw.process(now, ifx, f, len)
}

fn view(f: &[u8]) -> Ipv4View {
    Ipv4View::parse(f, ETH_HDR).unwrap()
}

/// LAN host opens TCP to SERVER:80; returns the NATed source port.
fn syn_out(fw: &mut Forwarder) -> u16 {
    let seg = tcp_segment(HOST, SERVER, 40001, 80, TCP_SYN, b"");
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg));
    let Verdict::Forward {
        egress,
        next_hop,
        len,
        ..
    } = run(fw, 0, LAN, &mut f)
    else {
        panic!()
    };
    assert_eq!((egress, next_hop), (WAN, GW));
    let f = &f[..len];
    let v = view(f);
    assert_eq!((v.src(f), v.ttl(f)), (ROUTER_WAN, 63));
    assert!(checksums_ok(f));
    wire::get16(f, v.l4)
}

#[test]
fn tcp_masquerade_both_directions() {
    let mut fw = router();
    let port = syn_out(&mut fw);
    // SYN+ACK from the server to the NAT port is translated back.
    let seg = tcp_segment(SERVER, ROUTER_WAN, 80, port, TCP_SYN | TCP_ACK, b"");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_TCP, 50, &seg));
    let Verdict::Forward {
        egress,
        next_hop,
        len,
        class,
        ..
    } = run(&mut fw, 1, WAN, &mut f)
    else {
        panic!()
    };
    assert_eq!((egress, next_hop), (LAN, HOST));
    let f = &f[..len];
    let v = view(f);
    assert_eq!((v.dst(f), wire::get16(f, v.l4 + 2)), (HOST, 40001));
    assert!(checksums_ok(f));
    assert_eq!(
        class.flow_hash,
        fw.ct.iter().next().unwrap().flow_hash,
        "both directions share the flow hash"
    );
    assert_eq!(fw.stats.forwarded, 2);
}

#[test]
fn unsolicited_inbound_is_firewalled_and_inbound_to_router_is_local() {
    let mut fw = router();
    let seg = tcp_segment(SERVER, HOST, 1234, 22, TCP_SYN, b"");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, HOST, PROTO_TCP, 64, &seg));
    assert_eq!(
        run(&mut fw, 0, WAN, &mut f),
        Verdict::Drop(DropReason::Firewall)
    );
    // To the router's own WAN address, no conntrack match: router stack.
    let seg = tcp_segment(SERVER, ROUTER_WAN, 1234, 22, TCP_SYN, b"");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_TCP, 64, &seg));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local);
}

#[test]
fn new_tcp_without_syn_is_invalid() {
    let mut fw = router();
    let seg = tcp_segment(HOST, SERVER, 40001, 80, TCP_ACK, b"");
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg));
    assert_eq!(
        run(&mut fw, 0, LAN, &mut f),
        Verdict::Drop(DropReason::Invalid)
    );
}

#[test]
fn icmp_echo_through_nat() {
    let mut fw = router();
    let mut f = to(
        LAN_MAC,
        ipv4_frame(
            HOST,
            SERVER,
            PROTO_ICMP,
            64,
            &icmp_echo(ICMP_ECHO_REQUEST, 7, 1),
        ),
    );
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!()
    };
    let v = view(&f[..len]);
    let id = wire::get16(&f, v.l4 + 4);
    assert!(checksums_ok(&f[..len]));
    let mut r = to(
        WAN_MAC,
        ipv4_frame(
            SERVER,
            ROUTER_WAN,
            PROTO_ICMP,
            60,
            &icmp_echo(ICMP_ECHO_REPLY, id, 1),
        ),
    );
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 1, WAN, &mut r) else {
        panic!()
    };
    let v = view(&r[..len]);
    assert_eq!(
        (egress, v.dst(&r), wire::get16(&r, v.l4 + 4)),
        (LAN, HOST, 7)
    );
    assert!(checksums_ok(&r[..len]));
}

#[test]
fn inbound_icmp_error_for_nat_flow_is_translated() {
    let mut fw = router();
    let port = syn_out(&mut fw);
    // An intermediate router reports TTL exceeded for our NATed SYN.
    let quote_seg = tcp_segment(ROUTER_WAN, SERVER, port, 80, TCP_SYN, b"");
    let quoted = ipv4_frame(ROUTER_WAN, SERVER, PROTO_TCP, 1, &quote_seg);
    let mut icmp = vec![wire::ICMP_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(&quoted[ETH_HDR..ETH_HDR + 28]);
    let c = wire::checksum(&icmp);
    wire::put16(&mut icmp, 2, c);
    let hop = Ipv4Addr::new(198, 51, 100, 1);
    let mut f = to(WAN_MAC, ipv4_frame(hop, ROUTER_WAN, PROTO_ICMP, 60, &icmp));
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 1, WAN, &mut f) else {
        panic!()
    };
    assert_eq!(egress, LAN);
    let f = &f[..len];
    let v = view(f);
    assert_eq!(
        (v.src(f), v.dst(f)),
        (hop, HOST),
        "outer: only the NATed side changes"
    );
    let inner = v.l4 + 8;
    assert_eq!(wire::get_ip(f, inner + 12), HOST, "inner source restored");
    assert_eq!(
        wire::get16(f, inner + 20),
        40001,
        "inner source port restored"
    );
    assert!(checksums_ok(f));
    assert_eq!(
        wire::checksum(&f[inner..inner + 20]),
        0,
        "inner header checksum"
    );
}

#[test]
fn inbound_parameter_problem_for_nat_flow_is_translated() {
    // RFC 5508 REQ-3: every error that quotes the packet, not only
    // unreachable and time exceeded.
    let mut fw = router();
    let port = syn_out(&mut fw);
    let quote_seg = tcp_segment(ROUTER_WAN, SERVER, port, 80, TCP_SYN, b"");
    let quoted = ipv4_frame(ROUTER_WAN, SERVER, PROTO_TCP, 60, &quote_seg);
    let mut icmp = vec![wire::ICMP_PARAM_PROBLEM, 0, 0, 0, 20, 0, 0, 0];
    icmp.extend_from_slice(&quoted[ETH_HDR..ETH_HDR + 28]);
    let c = wire::checksum(&icmp);
    wire::put16(&mut icmp, 2, c);
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_ICMP, 60, &icmp));
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 1, WAN, &mut f) else {
        panic!("parameter problem not forwarded")
    };
    assert_eq!(egress, LAN);
    let f = &f[..len];
    let v = view(f);
    assert_eq!((v.dst(f), f[v.l4]), (HOST, wire::ICMP_PARAM_PROBLEM));
    assert_eq!(wire::get_ip(f, v.l4 + 8 + 12), HOST, "inner source restored");
    assert!(checksums_ok(f));
}

#[test]
fn ttl_expiry_generates_icmp_time_exceeded() {
    let mut fw = router();
    let seg = udp_datagram(HOST, SERVER, 5000, 33434, b"traceroute");
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 1, &seg));
    let Verdict::Forward {
        egress,
        next_hop,
        len,
        ..
    } = run(&mut fw, 0, LAN, &mut f)
    else {
        panic!()
    };
    assert_eq!((egress, next_hop), (LAN, HOST));
    let f = &f[..len];
    let v = view(f);
    assert_eq!(
        (v.src(f), v.dst(f), v.proto, f[v.l4]),
        (ROUTER_LAN, HOST, PROTO_ICMP, wire::ICMP_TIME_EXCEEDED)
    );
    assert!(checksums_ok(f));
    assert_eq!(wire::get16(f, v.ip + 6), 0x4000, "DF: atomic (RFC 6864)");
    assert_eq!(
        wire::get_ip(f, v.l4 + 8 + 16),
        SERVER,
        "quotes the original header"
    );
    assert_eq!(fw.stats.icmp_errors_sent, 1);
}

#[test]
fn icmp_errors_are_rate_limited() {
    let mut fw = router();
    let mut sent = 0;
    for i in 0..100u16 {
        let seg = udp_datagram(HOST, SERVER, 5000 + i, 33434, b"x");
        let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 1, &seg));
        if matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }) {
            sent += 1;
        }
    }
    assert_eq!(sent, ICMP_BURST);
}

#[test]
fn local_delivery_cases() {
    let mut fw = router();
    let mut arp = vec![0u8; 64];
    let n = wire::build_arp_request(&mut arp, [2, 0, 0, 0, 0, 9], HOST, ROUTER_LAN);
    assert_eq!(fw.process(0, LAN, &mut arp, n), Verdict::Local);
    for dst in [
        ROUTER_LAN,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(192, 168, 1, 255),
        Ipv4Addr::new(224, 0, 0, 251),
    ] {
        let mut f = to(
            LAN_MAC,
            ipv4_frame(
                HOST,
                dst,
                PROTO_UDP,
                64,
                &udp_datagram(HOST, dst, 1, 53, b"q"),
            ),
        );
        assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local, "{dst}");
    }
    // WAN without an address yet (DHCP in progress): everything is local.
    fw.set_addr(WAN, None);
    let mut f = to(
        WAN_MAC,
        ipv4_frame(
            GW,
            ROUTER_WAN,
            PROTO_UDP,
            64,
            &udp_datagram(GW, ROUTER_WAN, 67, 68, b"offer"),
        ),
    );
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local);
}

#[test]
fn misc_drops() {
    let mut fw = router();
    let seg = udp_datagram(HOST, SERVER, 1, 2, b"");
    let mut f = to(
        [2, 9, 9, 9, 9, 9],
        ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &seg),
    );
    assert_eq!(
        run(&mut fw, 0, LAN, &mut f),
        Verdict::Drop(DropReason::NotForUs)
    );
    let other = Ipv4Addr::new(192, 168, 1, 50);
    let mut f = to(
        LAN_MAC,
        ipv4_frame(
            HOST,
            other,
            PROTO_UDP,
            64,
            &udp_datagram(HOST, other, 1, 2, b""),
        ),
    );
    assert_eq!(
        run(&mut fw, 0, LAN, &mut f),
        Verdict::Drop(DropReason::Hairpin)
    );
    fw.set_default_route(None);
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &seg));
    assert_eq!(
        run(&mut fw, 0, LAN, &mut f),
        Verdict::Drop(DropReason::NoRoute)
    );
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &seg));
    // MF, offset 128 B: a later fragment whose first one was not seen.
    f[ETH_HDR + 6] = 0x20;
    f[ETH_HDR + 7] = 16;
    let c = {
        f[ETH_HDR + 10] = 0;
        f[ETH_HDR + 11] = 0;
        wire::checksum(&f[ETH_HDR..ETH_HDR + 20])
    };
    wire::put16(&mut f, ETH_HDR + 10, c);
    assert_eq!(
        run(&mut fw, 0, LAN, &mut f),
        Verdict::Drop(DropReason::Fragment)
    );
}

#[test]
fn classification_marks_pure_acks_and_dscp() {
    let mut fw = router();
    let port = syn_out(&mut fw);
    let seg = tcp_segment(SERVER, ROUTER_WAN, 80, port, TCP_SYN | TCP_ACK, b"");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_TCP, 50, &seg));
    run(&mut fw, 1, WAN, &mut f);
    let seg = tcp_segment(HOST, SERVER, 40001, 80, TCP_ACK, b"");
    let mut frame = ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg);
    frame[ETH_HDR + 1] = 0xb8; // DSCP EF
    frame[ETH_HDR + 10] = 0;
    frame[ETH_HDR + 11] = 0;
    let c = wire::checksum(&frame[ETH_HDR..ETH_HDR + 20]);
    wire::put16(&mut frame, ETH_HDR + 10, c);
    let mut f = to(LAN_MAC, frame);
    let Verdict::Forward { class, .. } = run(&mut fw, 2, LAN, &mut f) else {
        panic!()
    };
    assert!(class.is_pure_ack);
    assert_eq!(class.dscp, 46);
    assert_eq!(
        fw.ct.iter().next().unwrap().tcp,
        Some(crate::conntrack::TcpState::Established)
    );
}

#[test]
fn wan_address_change_flushes_nat() {
    let mut fw = router();
    syn_out(&mut fw);
    assert_eq!(fw.ct.len(), 1);
    fw.set_addr(WAN, Some((Ipv4Addr::new(203, 0, 113, 11), 24)));
    assert_eq!(fw.ct.len(), 0);
}

#[test]
fn fuzz_never_panics() {
    let mut fw = router();
    let seg = tcp_segment(HOST, SERVER, 40001, 80, TCP_SYN, b"payload");
    let base = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg));
    let mut seed = 0xabcd_ef01_u32;
    for i in 0..30_000 {
        let mut f = base.clone();
        for _ in 0..6 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let j = seed as usize % (f.len() - 64);
            f[j] = (seed >> 8) as u8;
        }
        let len = (seed as usize >> 4) % (f.len() - 64 + 1);
        let ifx = (i % 2) as IfIndex;
        let _ = fw.process(i, ifx, &mut f, len);
    }
    // Later fragments with a recorded decision, mutated the same way.
    let dgram = udp_datagram(HOST, SERVER, 5000, 4500, &[3u8; 3000]);
    let frames = fragments(LAN_MAC, HOST, SERVER, PROTO_UDP, 5, &dgram, 1480);
    let mut f = frames[0].clone();
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    let d = fw.take_fragment().unwrap();
    for i in 0..30_000 {
        let mut f = frames[1 + i % 2].clone();
        for _ in 0..6 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let j = seed as usize % (f.len() - 64);
            f[j] = (seed >> 8) as u8;
        }
        let len = (seed as usize >> 4) % (f.len() - 64 + 1);
        let _ = fw.forward_fragment(i as u64, (i % 2) as IfIndex, &mut f, len, &d);
    }
}

// ---- sharding (M11): both directions of every connection hit one shard

const SHARDS: usize = 8;

fn shards() -> Vec<Forwarder> {
    (0..SHARDS)
        .map(|k| {
            let mut fw = Forwarder::new_shard(1000, 42, SHARDS as u16, k as u16);
            fw.add_interface(Interface {
                mac: WAN_MAC,
                addr: Some((ROUTER_WAN, 24)),
                role: Role::Wan,
        zone: 0,
            });
            fw.add_interface(Interface {
                mac: LAN_MAC,
                addr: Some((ROUTER_LAN, 24)),
                role: Role::Lan,
        zone: 1,
            });
            fw.set_default_route(Some((WAN, GW)));
            fw
        })
        .collect()
}

/// LAN → WAN through the shard `shard_of` picks; returns (shard, NAT port, translated frame).
fn out_sharded(
    fws: &mut [Forwarder],
    proto: u8,
    host: Ipv4Addr,
    sport: u16,
    server: Ipv4Addr,
) -> (usize, u16, Vec<u8>) {
    let l4 = match proto {
        PROTO_TCP => tcp_segment(host, server, sport, 80, TCP_SYN, b""),
        PROTO_UDP => udp_datagram(host, server, sport, 53, b"q"),
        _ => icmp_echo(ICMP_ECHO_REQUEST, sport, 1),
    };
    let mut f = to(LAN_MAC, ipv4_frame(host, server, proto, 64, &l4));
    let len = f.len() - 64;
    let k = shard_of(Role::Lan, &f[..len], SHARDS, 42, &ShardHints::default());
    let Verdict::Forward { len, .. } = fws[k].process(0, LAN, &mut f, len) else {
        panic!("outbound {proto} {host}:{sport} not forwarded")
    };
    let f = f[..len].to_vec();
    let v = view(&f);
    let port = if proto == PROTO_ICMP {
        wire::get16(&f, v.l4 + 4)
    } else {
        wire::get16(&f, v.l4)
    };
    (k, port, f)
}

#[test]
fn shards_keep_both_directions_together() {
    let mut fws = shards();
    let mut used = [0usize; SHARDS];
    for i in 0..200u16 {
        let proto = [PROTO_TCP, PROTO_UDP, PROTO_ICMP][i as usize % 3];
        let host = Ipv4Addr::new(192, 168, 1, 100 + (i % 50) as u8);
        let (k, port, _) = out_sharded(&mut fws, proto, host, 20_000 + i, SERVER);
        used[k] += 1;
        assert_eq!(
            port as usize % SHARDS,
            k,
            "NAT port outside the shard's class"
        );
        let l4 = match proto {
            PROTO_TCP => tcp_segment(SERVER, ROUTER_WAN, 80, port, TCP_SYN | TCP_ACK, b""),
            PROTO_UDP => udp_datagram(SERVER, ROUTER_WAN, 53, port, b"a"),
            _ => icmp_echo(ICMP_ECHO_REPLY, port, 1),
        };
        let mut r = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, proto, 50, &l4));
        let len = r.len() - 64;
        assert_eq!(
            shard_of(Role::Wan, &r[..len], SHARDS, 42, &ShardHints::default()),
            k,
            "reply maps to another shard"
        );
        let Verdict::Forward {
            egress, next_hop, ..
        } = fws[k].process(1, WAN, &mut r, len)
        else {
            panic!("reply not forwarded")
        };
        assert_eq!((egress, next_hop), (LAN, host));
        // Negative control: another shard does not know the connection,
        // so the reply is not forwarded (it goes to the router stack).
        let mut r2 = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, proto, 50, &l4));
        let other = fws[(k + 1) % SHARDS].process(1, WAN, &mut r2, len);
        assert!(
            !matches!(other, Verdict::Forward { .. }),
            "wrong shard forwarded: {other:?}"
        );
    }
    assert!(
        used.iter().all(|&n| n > 0),
        "flows not spread over shards: {used:?}"
    );
}

#[test]
fn shards_keep_endpoint_independent_mapping() {
    let mut fws = shards();
    let (k1, p1, _) = out_sharded(&mut fws, PROTO_UDP, HOST, 5000, SERVER);
    let (k2, p2, _) = out_sharded(
        &mut fws,
        PROTO_UDP,
        HOST,
        5000,
        Ipv4Addr::new(198, 51, 100, 99),
    );
    assert_eq!(
        (k1, p1),
        (k2, p2),
        "one internal endpoint, one shard and one external port"
    );
    // The internal port is kept when it is in the shard's class.
    let preserved = (0..SHARDS as u16 * 4)
        .map(|i| out_sharded(&mut fws, PROTO_UDP, HOST, 30_000 + i, SERVER))
        .filter(|&(_, p, _)| (30_000..30_000 + SHARDS as u16 * 4).contains(&p))
        .count();
    assert!(preserved > 0);
}

#[test]
fn shards_route_icmp_errors_to_the_connection() {
    let mut fws = shards();
    let (k, port, out) = out_sharded(&mut fws, PROTO_UDP, HOST, 6000, SERVER);
    // Destination unreachable from SERVER about our translated packet.
    let mut icmp = vec![wire::ICMP_DEST_UNREACH, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(&out[ETH_HDR..ETH_HDR + 28]);
    let c = wire::checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut e = to(
        WAN_MAC,
        ipv4_frame(SERVER, ROUTER_WAN, PROTO_ICMP, 50, &icmp),
    );
    let len = e.len() - 64;
    assert_eq!(wire::get16(&out, view(&out).l4), port);
    assert_eq!(shard_of(Role::Wan, &e[..len], SHARDS, 42, &ShardHints::default()), k);
    let Verdict::Forward {
        egress, next_hop, ..
    } = fws[k].process(2, WAN, &mut e, len)
    else {
        panic!("ICMP error not forwarded")
    };
    assert_eq!((egress, next_hop), (LAN, HOST));
}

#[test]
fn shards_route_icmp_errors_about_a_ping_to_it() {
    // An ICMP traceroute, seen from the outside: time exceeded about
    // our translated echo request (its identifier is the NAT "port").
    let mut fws = shards();
    for id in 1..=20u16 {
        let (k, nat, out) = out_sharded(&mut fws, PROTO_ICMP, HOST, id, SERVER);
        assert_ne!(nat, id, "translated");
        let hop = Ipv4Addr::new(198, 51, 100, 1);
        let mut e = icmp_about(WAN_MAC, hop, ROUTER_WAN, wire::ICMP_TIME_EXCEEDED, 0, &out);
        let len = e.len() - 64;
        assert_eq!(shard_of(Role::Wan, &e[..len], SHARDS, 42, &ShardHints::default()), k, "id {id}");
        let Verdict::Forward { egress, next_hop, len, .. } = fws[k].process(1, WAN, &mut e, len) else {
            panic!("error about ping {id} not forwarded")
        };
        assert_eq!((egress, next_hop), (LAN, HOST));
        let e = &e[..len];
        let inner = view(e).l4 + 8;
        assert_eq!((wire::get_ip(e, inner + 12), wire::get16(e, inner + 24)), (HOST, id), "as the host sent it");
        assert!(checksums_ok(e));
        // About another ping: nobody's.
        let mut other = out.clone();
        let at = view(&other).l4 + 4;
        wire::put16(&mut other, at, nat ^ SHARDS as u16);
        let mut e = icmp_about(WAN_MAC, hop, ROUTER_WAN, wire::ICMP_TIME_EXCEEDED, 0, &other);
        let len = e.len() - 64;
        assert!(!matches!(fws[k].process(1, WAN, &mut e, len), Verdict::Forward { .. }));
    }
}

#[test]
fn drop_reasons_are_listed_by_their_index() {
    // The status page counts by index and names by this list.
    let all = DropReason::all();
    assert!(all.iter().enumerate().all(|(i, r)| r.index() == i), "{all:?}");
    let names: alloc::collections::BTreeSet<&str> = all.iter().map(|r| r.name()).collect();
    assert_eq!(names.len(), DROP_REASONS);
}

#[test]
fn unsharded_is_unchanged() {
    assert_eq!(shard_of(Role::Lan, &[0u8; 60], 1, 42, &ShardHints::default()), 0);
    let mut fw = router();
    assert_eq!(fw.ct.shard(), (1, 0));
    syn_out(&mut fw);
}

/// A TCP segment with options (padded to 4 bytes).
fn tcp_with_options(src: Ipv4Addr, dst: Ipv4Addr, flags: u8, opts: &[u8]) -> Vec<u8> {
    let mut o = opts.to_vec();
    while !o.len().is_multiple_of(4) {
        o.push(0);
    }
    let mut s = vec![0u8; 20];
    wire::put16(&mut s, 0, 40001);
    wire::put16(&mut s, 2, 80);
    s[12] = (((20 + o.len()) / 4) << 4) as u8;
    s[13] = flags;
    wire::put16(&mut s, 14, 65535);
    s.extend_from_slice(&o);
    let c = wire::l4_checksum(src, dst, PROTO_TCP, &s);
    wire::put16(&mut s, 16, c);
    s
}

fn mss_of(f: &[u8], at: usize) -> u16 {
    wire::get16(f, view(f).l4 + at)
}

#[test]
fn mss_clamped_to_the_pppoe_mtu() {
    let mut fw = router();
    fw.set_mtu(WAN, 1492);
    // MSS 1460 at an even offset, then (after a NOP) at an odd one.
    for (opts, at) in [
        (&[2u8, 4, 0x05, 0xb4][..], 22),
        (&[1u8, 2, 4, 0x05, 0xb4][..], 23),
    ] {
        let seg = tcp_with_options(HOST, SERVER, TCP_SYN, opts);
        let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg));
        let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else {
            panic!()
        };
        let f = &f[..len];
        assert_eq!(mss_of(f, at), 1452);
        assert!(checksums_ok(f), "checksum after clamping at offset {at}");
        fw.ct = crate::conntrack::Conntrack::new(100, 42);
    }
    // Already small enough: untouched.
    let seg = tcp_with_options(HOST, SERVER, TCP_SYN, &[2, 4, 0x05, 0x00]);
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg));
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!()
    };
    assert_eq!(mss_of(&f[..len], 22), 1280);
}

#[test]
fn mss_clamped_on_the_syn_ack_too() {
    let mut fw = router();
    fw.set_mtu(WAN, 1492);
    let port = syn_out(&mut fw);
    let mut seg = tcp_with_options(SERVER, ROUTER_WAN, TCP_SYN | TCP_ACK, &[2, 4, 0x05, 0xb4]);
    wire::put16(&mut seg, 0, 80);
    wire::put16(&mut seg, 2, port);
    wire::put16(&mut seg, 16, 0);
    let c = wire::l4_checksum(SERVER, ROUTER_WAN, PROTO_TCP, &seg);
    wire::put16(&mut seg, 16, c);
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_TCP, 50, &seg));
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 1, WAN, &mut f) else {
        panic!()
    };
    assert_eq!(egress, LAN);
    assert_eq!(mss_of(&f[..len], 22), 1452);
    assert!(checksums_ok(&f[..len]));
}

#[test]
fn without_pppoe_a_standard_mss_is_left_alone() {
    let mut fw = router();
    let seg = tcp_with_options(HOST, SERVER, TCP_SYN, &[2, 4, 0x05, 0xb4]);
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_TCP, 64, &seg));
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!()
    };
    assert_eq!(mss_of(&f[..len], 22), 1460);
    assert!(checksums_ok(&f[..len]));
}

/// A LAN host's UDP datagram of `ip_len` bytes, DF set or not.
fn udp_out(ip_len: usize, df: bool) -> Vec<u8> {
    let payload = vec![0x5a; ip_len - 28];
    let seg = udp_datagram(HOST, SERVER, 5000, 53, &payload);
    let mut f = ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &seg);
    if !df {
        f[ETH_HDR + 6] = 0;
        wire::put16(&mut f, ETH_HDR + 10, 0);
        let c = wire::checksum(&f[ETH_HDR..ETH_HDR + 20]);
        wire::put16(&mut f, ETH_HDR + 10, c);
    }
    to(LAN_MAC, f)
}

#[test]
fn too_big_for_the_wan_mtu() {
    let mut fw = router();
    fw.set_mtu(WAN, 1492);
    // Fits exactly.
    let mut f = udp_out(1492, true);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    // One byte more with DF: ICMP fragmentation needed, MTU 1492, back
    // to the host from the router's LAN address.
    let mut f = udp_out(1493, true);
    let Verdict::Forward {
        egress,
        next_hop,
        len,
        ..
    } = run(&mut fw, 1, LAN, &mut f)
    else {
        panic!("no ICMP error")
    };
    assert_eq!((egress, next_hop), (LAN, HOST));
    let f = &f[..len];
    let v = view(f);
    assert_eq!((v.src(f), v.dst(f), v.proto), (ROUTER_LAN, HOST, PROTO_ICMP));
    assert_eq!((f[v.l4], f[v.l4 + 1]), (wire::ICMP_DEST_UNREACH, 4));
    assert_eq!(wire::get16(f, v.l4 + 6), 1492);
    assert_eq!(wire::checksum(&f[v.l4..v.l4 + v.l4_len]), 0);
    // The quoted header is the host's original one.
    assert_eq!(wire::get_ip(f, v.l4 + 8 + 12), HOST);
    // Without DF: forwarded (NAT applied), to be split to 1492.
    let mut f = udp_out(1493, false);
    let Verdict::Forward { egress, len, split, .. } = run(&mut fw, 2, LAN, &mut f) else {
        panic!("not forwarded")
    };
    assert_eq!((egress, split), (WAN, 1492));
    let plan = wire::SplitPlan::new(&f[..len], split).expect("splittable");
    assert_eq!(plan.pieces(), 2);
    assert_eq!(view(&f[..len]).src(&f[..len]), ROUTER_WAN, "translated before splitting");
    // A packet that fits is not split.
    let mut f = udp_out(1492, false);
    assert!(matches!(run(&mut fw, 3, LAN, &mut f), Verdict::Forward { split: 0, .. }));
    // Splitting off (negative control): dropped as before.
    fw.split = false;
    let mut f = udp_out(1493, false);
    assert_eq!(run(&mut fw, 4, LAN, &mut f), Verdict::Drop(DropReason::TooBig));
    assert_eq!(fw.stats.drops[DropReason::TooBig.index()], 1);
}

// ---- zones (docs/config-v2.md §6) ----------------------------------

const GUEST_MAC: Mac = [2, 0, 0, 0, 0, 3];
const ROUTER_GUEST: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 1);
const GUEST_HOST: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 100);
const GUEST: IfIndex = 2;

/// WAN (zone 0), LAN (zone 1), guest (zone 2): LAN may go anywhere,
/// guest only to the WAN; guest input only DHCP + DNS.
fn zoned(fw: &mut Forwarder) {
    fw.add_interface(Interface {
        mac: GUEST_MAC,
        addr: Some((ROUTER_GUEST, 24)),
        role: Role::Lan,
        zone: 2,
    });
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b101, 0b001],
        input: vec![None, None, Some(svc::DHCP | svc::DNS)],
        ..Policy::default()
    }));
}

fn tcp_frame(mac: Mac, src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let seg = tcp_segment(src, dst, sport, dport, flags, b"");
    to(mac, ipv4_frame(src, dst, PROTO_TCP, 64, &seg))
}

#[test]
fn zones_decide_new_flows_and_networks_are_not_natted() {
    let mut fw = router();
    zoned(&mut fw);
    // Guest → LAN: refused.
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 5000, 22, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    // LAN → guest: allowed, addresses untouched (no NAT between networks).
    let mut f = tcp_frame(LAN_MAC, HOST, GUEST_HOST, 6000, 80, TCP_SYN);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!("LAN → guest")
    };
    assert_eq!((egress, next_hop), (GUEST, GUEST_HOST));
    let v = view(&f[..len]);
    assert_eq!((v.src(&f), wire::get16(&f, v.l4)), (HOST, 6000));
    assert!(checksums_ok(&f[..len]));
    // ... and its reply comes back (tracked), though guest → LAN is refused.
    let mut r = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 80, 6000, TCP_SYN | TCP_ACK);
    assert!(matches!(run(&mut fw, 1, GUEST, &mut r), Verdict::Forward { egress: LAN, .. }));
    // Guest → WAN: masqueraded as before.
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, SERVER, 7000, 443, TCP_SYN);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 0, GUEST, &mut f) else {
        panic!("guest → WAN")
    };
    assert_eq!(view(&f[..len]).src(&f), ROUTER_WAN);
    // WAN → anything new: refused (the WAN zone forwards nowhere).
    let mut f = tcp_frame(WAN_MAC, SERVER, HOST, 443, 9000, TCP_SYN);
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(DropReason::Firewall));
    // Two interfaces of one zone reach each other without a forward bit.
    fw.set_policy(Some(Policy { forward: vec![0, 0b001, 0b001], ..Policy::default() }));
    fw.ifs[GUEST as usize].zone = 1;
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 5001, 22, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, .. }));
}

/// The WireGuard case: one interface (here the guest's, in zone 1 like
/// the LAN) whose hosts are in zones of their own by address.
#[test]
fn zones_by_address_on_one_interface() {
    let mut fw = router();
    zoned(&mut fw);
    // Zone 1 (lan) reaches the WAN and itself; zone 2 the WAN only and
    // only DNS on the router.
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b001, 0b001],
        input: vec![None, None, Some(svc::DNS)],
        ..Policy::default()
    }));
    fw.set_zone(GUEST, 1);
    let other = Ipv4Addr::new(10, 20, 0, 101);
    fw.set_addr_zones(GUEST, &[(GUEST_HOST, 32, 2)], &[]);
    // From the address in zone 2: to the LAN refused, to the WAN fine.
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 5000, 22, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, SERVER, 5000, 443, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: WAN, .. }));
    // Another address on the interface: its zone (1), same as the LAN.
    let mut f = tcp_frame(GUEST_MAC, other, HOST, 5001, 22, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, .. }));
    // Towards it: the LAN (zone 1) may not open flows to zone 2.
    let mut f = tcp_frame(LAN_MAC, HOST, GUEST_HOST, 6000, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Firewall));
    let mut f = tcp_frame(LAN_MAC, HOST, other, 6001, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: GUEST, .. }));
    // The router itself: zone 2's input policy.
    let udp = |src, dport| {
        let d = udp_datagram(src, ROUTER_GUEST, 5353, dport, b"q");
        to(GUEST_MAC, ipv4_frame(src, ROUTER_GUEST, PROTO_UDP, 64, &d))
    };
    assert_eq!(run(&mut fw, 0, GUEST, &mut udp(GUEST_HOST, 53)), Verdict::Local);
    assert_eq!(run(&mut fw, 0, GUEST, &mut udp(GUEST_HOST, 123)), Verdict::Drop(DropReason::Input));
    assert_eq!(run(&mut fw, 0, GUEST, &mut udp(other, 123)), Verdict::Local);
    // Moving `other` into zone 2 ends its LAN connections (recheck) and
    // refuses new ones; removing the table puts both back in zone 1.
    fw.set_addr_zones(GUEST, &[(Ipv4Addr::new(10, 20, 0, 100), 31, 2)], &[]);
    assert_eq!(fw.recheck(), 2, "other → LAN and LAN → other");
    let mut f = tcp_frame(GUEST_MAC, other, HOST, 5002, 22, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    fw.set_addr_zones(GUEST, &[], &[]);
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 5003, 22, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, .. }));
    // Only the interface given: the same address elsewhere keeps its zone.
    fw.set_addr_zones(LAN, &[(GUEST_HOST, 32, 2)], &[]);
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 5004, 22, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, .. }));
}

// ---- WireGuard uplink (docs/wireguard-uplink.md) --------------------

const TUN_MAC: Mac = [2, 0, 0, 0, 0, 4];
const ROUTER_TUN: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const PHONE: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 3);
const SITE: Ipv4Addr = Ipv4Addr::new(172, 16, 5, 9);
const TUN: IfIndex = 3;

/// The uplink peer's own address.
const VPS: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);

/// `zoned` plus the tunnel (zone 1, like the LAN) at 10.99.0.2/24; a
/// phone peer at 10.99.0.3 and another peer's site 172.16.5.0/24.
fn tunneled() -> Forwarder {
    let mut fw = router();
    zoned(&mut fw);
    fw.add_interface(Interface {
        mac: TUN_MAC,
        addr: Some((ROUTER_TUN, 24)),
        role: Role::Lan,
        zone: 1,
    });
    fw
}

fn uplink_for(from: &[IfIndex]) -> Option<Uplink> {
    Some(Uplink {
        ifx: TUN,
        from: from.iter().fold(0, |m, &i| m | 1 << i),
        others: vec![(SITE, 24), (PHONE, 32)],
        own: vec![(VPS, 32)],
    })
}

/// A TCP SYN from `src` on `ifx` to SERVER:80: (egress, source, source
/// port) as it leaves.
fn out(fw: &mut Forwarder, ifx: IfIndex, mac: Mac, src: Ipv4Addr, sport: u16) -> (IfIndex, Ipv4Addr, u16) {
    let mut f = tcp_frame(mac, src, SERVER, sport, 80, TCP_SYN);
    let Verdict::Forward { egress, next_hop, len, .. } = run(fw, 0, ifx, &mut f) else {
        panic!("{src} → SERVER not forwarded")
    };
    let f = &f[..len];
    let v = view(f);
    assert!(checksums_ok(f));
    assert_eq!(next_hop, if egress == WAN { GW } else { SERVER });
    (egress, v.src(f), wire::get16(f, v.l4))
}

// ---- WireGuard site-to-site (docs/wireguard-site.md) ----------------

/// A TCP SYN from `src` on `ifx` to `dst`:22: (egress, source) as it
/// leaves, or the drop.
fn site_syn(fw: &mut Forwarder, ifx: IfIndex, mac: Mac, src: Ipv4Addr, dst: Ipv4Addr, sport: u16) -> Result<(IfIndex, Ipv4Addr), DropReason> {
    let mut f = tcp_frame(mac, src, dst, sport, 22, TCP_SYN);
    match run(fw, 0, ifx, &mut f) {
        Verdict::Forward { egress, len, .. } => {
            assert!(checksums_ok(&f[..len]));
            Ok((egress, view(&f[..len]).src(&f[..len])))
        }
        Verdict::Drop(r) => Err(r),
        v => panic!("{v:?}"),
    }
}

#[test]
fn site_subnet_behind_a_peer_is_routed_into_the_tunnel_without_nat() {
    let mut fw = tunneled();
    let site_host = Ipv4Addr::new(172, 16, 5, 20);
    // Without the route (control): the site is the internet, masqueraded
    // out of the WAN, and its address out of the tunnel is spoofed.
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7000), Ok((WAN, ROUTER_WAN)));
    assert_eq!(site_syn(&mut fw, TUN, TUN_MAC, site_host, HOST, 7001), Err(DropReason::Spoofed));
    fw.set_tunnel_routes(TUN, &[(Ipv4Addr::new(172, 16, 5, 77), 24)], &[]);
    assert!(fw.routes.get(Ipv4Addr::new(172, 16, 5, 0), 24).is_some(), "the prefix masked");
    assert_eq!(fw.recheck(), 1, "the flow out of the WAN moves");
    // The LAN to the site: into the tunnel with its own address.
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7002), Ok((TUN, HOST)));
    let mut f = tcp_frame(TUN_MAC, SITE, HOST, 22, 7002, TCP_SYN | TCP_ACK);
    assert!(matches!(run(&mut fw, 1, TUN, &mut f), Verdict::Forward { egress: LAN, .. }), "the reply back");
    // The site to the LAN: its source accepted from the tunnel (the
    // tunnel's zone, lan), refused from a network.
    assert_eq!(site_syn(&mut fw, TUN, TUN_MAC, site_host, HOST, 7003), Ok((LAN, site_host)));
    assert_eq!(site_syn(&mut fw, GUEST, GUEST_MAC, site_host, HOST, 7004), Err(DropReason::Spoofed));
    // The uplink's default does not take it (the longer match wins).
    fw.set_uplink(uplink_for(&[LAN]));
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7005), Ok((TUN, HOST)));
    fw.set_uplink(None);
    // Only while the tunnel has an address.
    fw.set_addr(TUN, None);
    assert!(fw.routes.get(Ipv4Addr::new(172, 16, 5, 0), 24).is_none());
    fw.set_addr(TUN, Some((ROUTER_TUN, 24)));
    assert!(fw.routes.get(Ipv4Addr::new(172, 16, 5, 0), 24).is_some());
    // Removed: out of the WAN again, the tunnel's flows rechecked.
    fw.set_tunnel_routes(TUN, &[], &[]);
    assert_eq!(fw.recheck(), 3, "both flows to the site (no NAT, now out of the WAN) and the one from it");
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7006), Ok((WAN, ROUTER_WAN)));
}

// ---- Client of a VPN server (docs/wireguard-client.md) ---------------

/// Our address on the server's network, SITE/24.
const OURS: Ipv4Addr = Ipv4Addr::new(172, 16, 5, 10);

fn client_of(fw: &mut Forwarder, addr: Ipv4Addr) {
    fw.set_tunnel_routes(TUN, &[(SITE, 24)], &[]);
    fw.set_client_peers(TUN, vec![ClientPeer { addr, nets: vec![(SITE, 24)] }]);
}

#[test]
fn client_peer_sees_one_address_and_its_answers_come_back() {
    let mut fw = tunneled();
    client_of(&mut fw, OURS);
    for (ifx, mac, host) in [(LAN, LAN_MAC, HOST), (GUEST, GUEST_MAC, GUEST_HOST)] {
        if ifx == GUEST {
            fw.set_zone(GUEST, 1); // the LAN's zone, may reach the tunnel
        }
        let mut f = tcp_frame(mac, host, SITE, 7000, 22, TCP_SYN);
        let Verdict::Forward { egress: TUN, len, .. } = run(&mut fw, 0, ifx, &mut f) else { panic!("{host} not forwarded") };
        assert!(checksums_ok(&f[..len]));
        let v = view(&f[..len]);
        assert_eq!((v.src(&f), v.dst(&f)), (OURS, SITE));
        let mut r = tcp_frame(TUN_MAC, SITE, OURS, 22, wire::get16(&f, v.l4), TCP_SYN | TCP_ACK);
        let Verdict::Forward { egress, len, .. } = run(&mut fw, 1, TUN, &mut r) else { panic!("answer to {host} not forwarded") };
        let v = view(&r[..len]);
        assert_eq!((egress, v.dst(&r), wire::get16(&r, v.l4 + 2)), (ifx, host, 7000));
    }
    // The internet as before.
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SERVER, 7001), Ok((WAN, ROUTER_WAN)));
    // Another peer's side has its own address and role.
    assert_eq!(fw.at4(TUN, PHONE).role, Role::Lan);
}

#[test]
fn client_peer_opens_nothing_whatever_its_zone() {
    // The tunnel is in the LAN's zone, which may do everything.
    let mut fw = tunneled();
    client_of(&mut fw, OURS);
    assert_eq!(site_syn(&mut fw, TUN, TUN_MAC, SITE, HOST, 7100), Err(DropReason::Firewall), "to the LAN");
    assert_eq!(site_syn(&mut fw, TUN, TUN_MAC, SITE, SERVER, 7101), Err(DropReason::Firewall), "to the internet");
    assert_eq!(site_syn(&mut fw, TUN, TUN_MAC, OURS, HOST, 7102), Err(DropReason::Spoofed), "as ourselves");
    // Control: a site (no address of ours) in that zone may.
    fw.set_client_peers(TUN, vec![]);
    assert_eq!(site_syn(&mut fw, TUN, TUN_MAC, SITE, HOST, 7103), Ok((LAN, SITE)));
}

#[test]
fn client_address_is_the_router() {
    let mut fw = tunneled();
    client_of(&mut fw, OURS);
    let mut f = tcp_frame(LAN_MAC, HOST, OURS, 7200, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local, "not into the tunnel, to come back");
    let mut f = tcp_frame(TUN_MAC, SITE, OURS, 7201, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, TUN, &mut f), Verdict::Local, "no flow: the input policy decides (none here)");
}

#[test]
fn client_address_changed_or_gone_moves_the_tracked_flows() {
    let mut fw = tunneled();
    fw.set_tunnel_routes(TUN, &[(SITE, 24)], &[]);
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7300), Ok((TUN, HOST)));
    client_of(&mut fw, OURS);
    assert_eq!(fw.recheck(), 1, "the flow without NAT");
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7301), Ok((TUN, OURS)));
    assert_eq!(fw.recheck(), 0, "nothing changed");
    let other = Ipv4Addr::new(172, 16, 5, 11);
    client_of(&mut fw, other);
    assert_eq!(fw.recheck(), 1, "the flow from the old address");
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7302), Ok((TUN, other)));
    fw.set_client_peers(TUN, vec![]);
    assert_eq!(fw.recheck(), 1);
    assert_eq!(site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7303), Ok((TUN, HOST)));
}

/// A flow to a VPN server's network and its answers meet in one shard,
/// also from a port forward's target (whose WAN port is not used there).
#[test]
fn client_peer_flows_keep_one_shard() {
    let forwards = [PortForward { protos: proto::TCP | proto::UDP, ..fwd(8443, 8443, Some(443), None, true) }];
    let internal = [(ROUTER_LAN, 24), (ROUTER_TUN, 24)];
    let hints = ShardHints { internal: &internal, routed: &[], wan: Some(ROUTER_WAN), forwards: &forwards, redirects: &[], hashed_ports: false };
    let mut fws = shards();
    for fw in &mut fws {
        with_forwards(fw, forwards.to_vec());
        let t = fw.add_interface(Interface { mac: TUN_MAC, addr: Some((ROUTER_TUN, 24)), role: Role::Lan, zone: 1 });
        fw.set_tunnel_routes(t, &[(SITE, 24)], &[]);
        fw.set_client_peers(t, vec![ClientPeer { addr: OURS, nets: vec![(SITE, 24)] }]);
    }
    let mut used = [false; SHARDS];
    for i in 0..64u16 {
        let (tun, sport) = (fws[0].client_peers.ifx, if i < 32 { 5000 + i } else { 443 });
        let host = Ipv4Addr::new(172, 16, 5, 100 + i as u8);
        let mut f = to(LAN_MAC, ipv4_frame(NAS, host, PROTO_UDP, 64, &udp_datagram(NAS, host, sport, 53, b"q")));
        let len = f.len() - 64;
        let k = shard_of(Role::Lan, &f[..len], SHARDS, 42, &hints);
        used[k] = true;
        let Verdict::Forward { egress, len, .. } = fws[k].process(0, LAN, &mut f, len) else { panic!("out {i}") };
        assert_eq!((egress, ports(&f[..len]).0), (tun, OURS));
        let nat = ports(&f[..len]).1;
        let mut r = to(TUN_MAC, ipv4_frame(host, OURS, PROTO_UDP, 64, &udp_datagram(host, OURS, 53, nat, b"a")));
        let len = r.len() - 64;
        assert_eq!(shard_of(Role::Wan, &r[..len], SHARDS, 42, &hints), k, "answer {i} (port {sport} as {nat})");
        let Verdict::Forward { egress: LAN, len, .. } = fws[k].process(1, tun, &mut r, len) else { panic!("in {i}") };
        assert_eq!(ports(&r[..len]), (host, 53, NAS, sport));
    }
    assert!(used.iter().filter(|&&u| u).count() > 1, "one shard proves nothing");
}

/// Two places with the same LAN, clients of one server: it sees two
/// addresses, never the LAN's.
#[test]
fn two_clients_with_the_same_lan_do_not_clash() {
    let seen: Vec<_> = [OURS, Ipv4Addr::new(172, 16, 5, 11)]
        .into_iter()
        .map(|a| {
            let mut fw = tunneled();
            client_of(&mut fw, a);
            site_syn(&mut fw, LAN, LAN_MAC, HOST, SITE, 7400).unwrap().1
        })
        .collect();
    assert_eq!(seen, [OURS, Ipv4Addr::new(172, 16, 5, 11)]);
}

#[test]
fn site_subnet_v6_only_while_the_tunnel_has_ipv6() {
    let mut fw = tunneled();
    let site6: Ipv6Addr = "fd77:1:2:3::".parse().unwrap();
    fw.set_tunnel_routes(TUN, &[], &[(site6, 64)]);
    assert!(fw.routes6.get(site6, 64).is_none(), "no IPv6 on the tunnel");
    fw.set_gua6(TUN, Some(("fd00:99::2".parse().unwrap(), 64)));
    let r = fw.routes6.get(site6, 64).copied().expect("routed once the tunnel has IPv6");
    assert_eq!((r.egress, r.gateway, r.kind), (TUN, None, RouteKind::Static));
    fw.set_tunnel_routes(TUN, &[], &[]);
    assert!(fw.routes6.get(site6, 64).is_none());
}

#[test]
fn uplink_takes_the_networks_internet_through_the_tunnel() {
    let mut fw = tunneled();
    fw.set_uplink(uplink_for(&[LAN]));
    // The LAN's internet: into the tunnel, from the tunnel address.
    let (egress, src, port) = out(&mut fw, LAN, LAN_MAC, HOST, 40001);
    assert_eq!((egress, src), (TUN, ROUTER_TUN));
    // The reply out of the tunnel goes back to the host.
    let mut f = tcp_frame(TUN_MAC, SERVER, ROUTER_TUN, 80, port, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 1, TUN, &mut f) else {
        panic!("reply not forwarded")
    };
    let v = view(&f[..len]);
    assert_eq!((egress, v.dst(&f[..len]), wire::get16(&f[..len], v.l4 + 2)), (LAN, HOST, 40001));
    // The guest network is not in the uplink: the WAN, as before; so is
    // a peer on the tunnel (the phone).
    assert_eq!(out(&mut fw, GUEST, GUEST_MAC, GUEST_HOST, 40002).0, WAN);
    let (egress, src, _) = out(&mut fw, TUN, TUN_MAC, PHONE, 40003);
    assert_eq!((egress, src), (WAN, ROUTER_WAN), "a phone on the tunnel still leaves through the WAN");
    // Between networks: no change (the LAN reaches the guest network).
    let mut f = tcp_frame(LAN_MAC, HOST, GUEST_HOST, 6000, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: GUEST, .. }));
}

#[test]
fn uplink_side_is_the_wan_for_firewall_and_spoofing() {
    let mut fw = tunneled();
    fw.set_uplink(uplink_for(&[LAN]));
    // A new flow from the internet through the tunnel: zone wan, which
    // may not open flows into the LAN.
    let mut f = tcp_frame(TUN_MAC, SERVER, HOST, 5000, 22, TCP_SYN);
    assert_eq!(run(&mut fw, 0, TUN, &mut f), Verdict::Drop(DropReason::Firewall));
    // Without the uplink the tunnel's zone (lan) would (control).
    fw.set_uplink(None);
    let mut f = tcp_frame(TUN_MAC, PHONE, HOST, 5000, 22, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, TUN, &mut f), Verdict::Forward { egress: LAN, .. }));
    fw.set_uplink(uplink_for(&[LAN]));
    // A LAN address coming out of the uplink is spoofed, as from the WAN.
    let mut f = tcp_frame(TUN_MAC, Ipv4Addr::new(10, 20, 0, 50), HOST, 5001, 22, TCP_SYN);
    assert_eq!(run(&mut fw, 0, TUN, &mut f), Verdict::Drop(DropReason::Spoofed));
    // Another peer's prefix is not the uplink's side (its zone, lan).
    assert!(!fw.uplink_side(TUN, SITE) && !fw.uplink_side(TUN, PHONE) && fw.uplink_side(TUN, SERVER));
    assert!(!fw.uplink_side(LAN, SERVER), "only on the tunnel");
}

/// The tunnel lets the uplink peer send from every address no other
/// peer claims: a free one in the tunnel's subnet must not put it in the
/// tunnel's zone (docs/security-audit.md §5 item 16).
#[test]
fn uplink_cannot_pose_as_a_free_tunnel_address() {
    let mut fw = tunneled();
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b111, 0b001],
        input: vec![Some(0), None, Some(0)],
        ..Policy::default()
    }));
    // The uplink peer confined to zone 2, the tunnel in zone 1 (lan).
    fw.set_addr_zones(TUN, &[(VPS, 32, 2)], &[]);
    let free = Ipv4Addr::new(10, 99, 0, 77);
    let syn = |fw: &mut Forwarder, src, dst, dport| run(fw, 0, TUN, &mut tcp_frame(TUN_MAC, src, dst, 5000, dport, TCP_SYN));
    let mut sport = 6000;
    for own in [vec![(VPS, 32)], vec![]] {
        fw.set_uplink(uplink_for(&[LAN]).map(|u| Uplink { own, ..u }));
        for src in [free, ROUTER_TUN, SERVER] {
            assert_eq!(syn(&mut fw, src, HOST, 22), Verdict::Drop(DropReason::Firewall), "{src} to the LAN");
            assert_eq!(syn(&mut fw, src, ROUTER_TUN, 80), Verdict::Drop(DropReason::Input), "{src} to the router");
        }
        // The LAN to such an address: as to the internet, masqueraded,
        // and the answer comes back.
        sport += 1;
        let mut f = tcp_frame(LAN_MAC, HOST, free, sport, 80, TCP_SYN);
        let Verdict::Forward { egress: TUN, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!("to {free}") };
        let (src, nat) = (view(&f[..len]).src(&f[..len]), wire::get16(&f, view(&f[..len]).l4));
        assert_eq!(src, ROUTER_TUN);
        let mut r = tcp_frame(TUN_MAC, free, ROUTER_TUN, 80, nat, TCP_SYN | TCP_ACK);
        assert!(matches!(run(&mut fw, 1, TUN, &mut r), Verdict::Forward { egress: LAN, .. }));
    }
    // Its own address: the peer's zone (2: not the LAN, not the router),
    // or the tunnel's (1) when it has none.
    fw.set_uplink(uplink_for(&[LAN]));
    assert_eq!(syn(&mut fw, VPS, HOST, 22), Verdict::Drop(DropReason::Firewall));
    assert_eq!(syn(&mut fw, VPS, ROUTER_TUN, 80), Verdict::Drop(DropReason::Input));
    fw.set_addr_zones(TUN, &[], &[]);
    assert!(matches!(syn(&mut fw, VPS, HOST, 22), Verdict::Forward { egress: LAN, .. }));
    assert_eq!(syn(&mut fw, VPS, ROUTER_TUN, 80), Verdict::Local);
    // Another peer keeps its zone.
    assert!(matches!(syn(&mut fw, PHONE, HOST, 22), Verdict::Forward { egress: LAN, .. }));
    // Control: were the address the uplink's own, it would be let in.
    fw.set_uplink(uplink_for(&[LAN]).map(|u| Uplink { own: vec![(VPS, 24)], ..u }));
    assert!(matches!(syn(&mut fw, free, HOST, 23), Verdict::Forward { egress: LAN, .. }));
}

#[test]
fn uplink_on_or_off_moves_the_tracked_internet_flows() {
    let mut fw = tunneled();
    // Before: the LAN and the guest network out of the WAN.
    assert_eq!(out(&mut fw, LAN, LAN_MAC, HOST, 40001).0, WAN);
    assert_eq!(out(&mut fw, GUEST, GUEST_MAC, GUEST_HOST, 40002).0, WAN);
    let mut f = tcp_frame(LAN_MAC, HOST, GUEST_HOST, 6000, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: GUEST, .. }));
    // The uplink for the LAN: only its WAN flow goes (it would leave
    // with another address now).
    fw.set_uplink(uplink_for(&[LAN]));
    assert_eq!(fw.recheck(), 1);
    assert_eq!(out(&mut fw, LAN, LAN_MAC, HOST, 40003).0, TUN);
    assert_eq!(fw.recheck(), 0, "nothing else moves");
    // Off again: the tunnel's flow goes.
    fw.set_uplink(None);
    assert_eq!(fw.recheck(), 1);
    assert_eq!(out(&mut fw, LAN, LAN_MAC, HOST, 40004).0, WAN);
}

#[test]
fn input_policy_limits_what_a_zone_reaches_on_the_router() {
    let mut fw = router();
    zoned(&mut fw);
    let udp = |dport| {
        let d = udp_datagram(GUEST_HOST, ROUTER_GUEST, 5353, dport, b"q");
        to(GUEST_MAC, ipv4_frame(GUEST_HOST, ROUTER_GUEST, PROTO_UDP, 64, &d))
    };
    assert_eq!(run(&mut fw, 0, GUEST, &mut udp(53)), Verdict::Local, "DNS allowed");
    assert_eq!(run(&mut fw, 0, GUEST, &mut udp(123)), Verdict::Drop(DropReason::Input), "NTP not");
    // mDNS to the group: refused unless the zone allows it.
    let mdns = || {
        let group = Ipv4Addr::new(224, 0, 0, 251);
        let d = udp_datagram(GUEST_HOST, group, 5353, 5353, b"q");
        to([0x01, 0x00, 0x5e, 0, 0, 0xfb], ipv4_frame(GUEST_HOST, group, PROTO_UDP, 255, &d))
    };
    assert_eq!(run(&mut fw, 0, GUEST, &mut mdns()), Verdict::Drop(DropReason::Input), "mDNS not allowed");
    let mut p = fw.policy.clone().unwrap();
    p.input[2] = p.input[2].map(|m| m | svc::MDNS);
    fw.set_policy(Some(p.clone()));
    assert_eq!(run(&mut fw, 0, GUEST, &mut mdns()), Verdict::Local, "mDNS allowed");
    p.input[2] = p.input[2].map(|m| m & !svc::MDNS);
    fw.set_policy(Some(p));
    // DHCP to the broadcast address.
    let d = udp_datagram(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, b"discover");
    let mut f = to([0xff; 6], ipv4_frame(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, PROTO_UDP, 64, &d));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Local, "DHCP allowed");
    // UniFi devices: reports and announcements, only if allowed.
    for allow in [false, true] {
        let mut p = fw.policy.clone().unwrap();
        p.input[2] = p.input[2].map(|m| if allow { m | svc::UNIFI } else { m & !svc::UNIFI });
        fw.set_policy(Some(p));
        let want = if allow { Verdict::Local } else { Verdict::Drop(DropReason::Input) };
        let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 5000, 8080, TCP_SYN);
        assert_eq!(run(&mut fw, 0, GUEST, &mut f), want, "report, allowed: {allow}");
        let d = udp_datagram(GUEST_HOST, Ipv4Addr::BROADCAST, 5000, 10001, b"a");
        let mut f = to([0xff; 6], ipv4_frame(GUEST_HOST, Ipv4Addr::BROADCAST, PROTO_UDP, 64, &d));
        assert_eq!(run(&mut fw, 0, GUEST, &mut f), want, "announcement, allowed: {allow}");
    }
    let mut p = fw.policy.clone().unwrap();
    p.input[2] = p.input[2].map(|m| m & !svc::UNIFI);
    fw.set_policy(Some(p));
    // The web interface, on the guest address or on the LAN address.
    for dst in [ROUTER_GUEST, ROUTER_LAN] {
        let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, dst, 5000, 80, TCP_SYN);
        assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Input), "{dst}");
    }
    let echo = icmp_echo(ICMP_ECHO_REQUEST, 7, 1);
    let mut f = to(GUEST_MAC, ipv4_frame(GUEST_HOST, ROUTER_GUEST, PROTO_ICMP, 64, &echo));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Input), "ping");
    assert_eq!(fw.stats.drops[DropReason::Input.index()], 7, "NTP, mDNS, UniFi ×2, web ×2, ping");
    // The LAN zone accepts everything.
    let mut f = tcp_frame(LAN_MAC, HOST, ROUTER_LAN, 5000, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local);
}

#[test]
fn wan_input_drops_all_but_replies_to_router_clients() {
    let mut fw = router();
    zoned(&mut fw);
    let mut p = fw.policy.clone().unwrap();
    p.input[0] = Some(0); // the kernel's WAN zone: nothing for the router
    fw.set_policy(Some(p));
    let udp = |dport| {
        let d = udp_datagram(SERVER, ROUTER_WAN, 53, dport, b"a");
        to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_UDP, 64, &d))
    };
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(65_100)), Verdict::Local, "DNS upstream reply");
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(60_000)), Verdict::Local, "SNTP reply");
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(68)), Verdict::Local, "DHCP client");
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(53)), Verdict::Drop(DropReason::Input), "no DNS service");
    // TCP: no router clients, so the client range is not a way in.
    for dport in [22, 80, 60_000, 65_535] {
        let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 40_000, dport, TCP_SYN);
        assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(DropReason::Input), "tcp {dport}");
    }
    let echo = icmp_echo(ICMP_ECHO_REQUEST, 7, 1);
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_ICMP, 64, &echo));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(DropReason::Input), "ping");
    let reply = icmp_echo(0, 7, 1);
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_ICMP, 64, &reply));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local, "echo reply");
}

#[test]
fn udp_to_the_client_range_passes_only_to_bound_ports() {
    static PORTS: ClientPorts = ClientPorts::new();
    let mut fw = router();
    zoned(&mut fw);
    let mut p = fw.policy.clone().unwrap();
    p.input[0] = Some(0);
    fw.set_policy(Some(p));
    fw.set_client_ports(&PORTS);
    PORTS.open(61_234);
    PORTS.open(60_100);
    let udp = |sport, dport| {
        let d = udp_datagram(SERVER, ROUTER_WAN, sport, dport, b"a");
        to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_UDP, 64, &d))
    };
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(53, 61_234)), Verdict::Local, "a query's port");
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(123, 60_100)), Verdict::Local, "SNTP's port");
    // Anything else in the range: dropped silently, no port unreachable
    // from the host stack, so a scan cannot tell bound from unbound.
    for dport in [60_000, 61_233, 61_235, 65_000, 65_535] {
        assert_eq!(run(&mut fw, 0, WAN, &mut udp(53, dport)), Verdict::Drop(DropReason::Input), "{dport}");
    }
    PORTS.close(61_234);
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(53, 61_234)), Verdict::Drop(DropReason::Input), "closed again");
    // The DHCP client: only from a server's port 67.
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(67, 68)), Verdict::Local);
    assert_eq!(run(&mut fw, 0, WAN, &mut udp(40_000, 68)), Verdict::Drop(DropReason::Input));
    assert!(!PORTS.is_open(59_999) && !PORTS.is_open(68), "outside the range: never open");
    PORTS.open(68);
    assert!(!PORTS.is_open(68));
}

#[test]
fn ipv6_udp_to_the_client_range_passes_only_to_bound_ports() {
    static PORTS: ClientPorts = ClientPorts::new();
    let mut fw = router6();
    fw.set_client_ports(&PORTS);
    PORTS.open(65_535);
    let gw = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let me = wire::link_local(WAN_MAC);
    let udp = |sport, dport| ipv6_frame(WAN_MAC, gw, me, 64, &[], PROTO_UDP, &l4(sport, dport));
    assert_eq!(v6(&mut fw, WAN, udp(53, 65_535)), LOCAL, "the last port of the range");
    assert_eq!(v6(&mut fw, WAN, udp(53, 65_534)), dropped(DropReason::Input));
    assert_eq!(v6(&mut fw, WAN, udp(547, 546)), LOCAL, "DHCPv6 from a server");
    assert_eq!(v6(&mut fw, WAN, udp(53, 546)), dropped(DropReason::Input));
    // A DHCPv6 server that answers from another port: refused, but seen.
    assert_eq!(PORTS.take_dhcp6_other(), Some(53));
    assert_eq!(PORTS.take_dhcp6_other(), None);
    v6(&mut fw, WAN, ipv6_frame(WAN_MAC, "2001:db8::1".parse().unwrap(), me, 64, &[], PROTO_UDP, &l4(53, 546)));
    assert_eq!(PORTS.take_dhcp6_other(), None, "not from the link");
}

#[test]
fn tcp_replies_pass_only_from_the_routers_own_tcp_servers() {
    let mut fw = router();
    zoned(&mut fw);
    let mut p = fw.policy.clone().unwrap();
    p.input[0] = Some(0);
    p.router_tcp_peers = vec![(SERVER, 853)];
    fw.set_policy(Some(p));
    let seg = |src, sport, dport| tcp_frame(WAN_MAC, src, ROUTER_WAN, sport, dport, TCP_SYN | TCP_ACK);
    // The DNS-over-TLS server answering the router's connection.
    assert_eq!(run(&mut fw, 0, WAN, &mut seg(SERVER, 853, 61_234)), Verdict::Local, "DoT reply");
    // Not from that server and port, or not to a client port: input.
    let other = Ipv4Addr::new(198, 51, 100, 99);
    for (src, sport, dport) in [(other, 853, 61_234), (SERVER, 443, 61_234), (SERVER, 853, 22), (SERVER, 853, 59_999)] {
        assert_eq!(
            run(&mut fw, 0, WAN, &mut seg(src, sport, dport)),
            Verdict::Drop(DropReason::Input),
            "{src}:{sport} → {dport}"
        );
    }
    // A plain-TCP client port open (DNS over TCP to a lease's server):
    // from anyone to that port only, while it is open.
    static TCP_PORTS: ClientPorts = ClientPorts::new();
    fw.set_tcp_client_ports(&TCP_PORTS);
    TCP_PORTS.open(62_000);
    assert_eq!(run(&mut fw, 0, WAN, &mut seg(other, 53, 62_000)), Verdict::Local, "open port");
    assert_eq!(run(&mut fw, 0, WAN, &mut seg(other, 53, 62_001)), Verdict::Drop(DropReason::Input));
    TCP_PORTS.close(62_000);
    assert_eq!(run(&mut fw, 0, WAN, &mut seg(other, 53, 62_000)), Verdict::Drop(DropReason::Input), "closed");
}

#[test]
fn flows_between_networks_keep_one_shard() {
    let internal = [(ROUTER_LAN, 24), (ROUTER_GUEST, 24)];
    let mut fws: Vec<Forwarder> = shards();
    for fw in &mut fws {
        zoned(fw);
    }
    for i in 0..64u16 {
        let host = Ipv4Addr::new(192, 168, 1, 100 + (i % 20) as u8);
        let mut f = tcp_frame(LAN_MAC, host, GUEST_HOST, 30_000 + i, 80, TCP_SYN);
        let len = f.len() - 64;
        let k = shard_of(Role::Lan, &f[..len], SHARDS, 42, &ShardHints { internal: &internal, ..Default::default() });
        assert!(matches!(fws[k].process(0, LAN, &mut f, len), Verdict::Forward { egress: GUEST, .. }));
        let mut r = tcp_frame(GUEST_MAC, GUEST_HOST, host, 80, 30_000 + i, TCP_SYN | TCP_ACK);
        let len = r.len() - 64;
        let kr = shard_of(Role::Lan, &r[..len], SHARDS, 42, &ShardHints { internal: &internal, ..Default::default() });
        assert_eq!(kr, k, "reply of flow {i} in another shard");
        assert!(matches!(fws[kr].process(1, GUEST, &mut r, len), Verdict::Forward { egress: LAN, .. }));
    }
}

// ---- rules (docs/config-v2.md §3) ----------------------------------

fn rule(from: Option<u8>, to: RuleTo, protos: u8, accept: bool) -> Rule {
    let action = if accept { Action::Accept } else { Action::Drop };
    Rule { from, to, protos, src: None, dst: None, dport: None, action, v6: Rule6::default() }
}

fn with_rules(fw: &mut Forwarder, rules: Vec<Rule>) {
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b101, 0b001],
        input: vec![None, None, Some(svc::DHCP | svc::DNS)],
        rules,
        ..Policy::default()
    }));
}

#[test]
fn rules_decide_before_the_zones_first_match_wins() {
    let mut fw = router();
    zoned(&mut fw);
    let nas = Ipv4Addr::new(192, 168, 1, 10);
    with_rules(&mut fw, vec![
        // Guest may ping the NAS (zones say guest -> lan: no) ...
        Rule { dst: Some((nas, 32)), ..rule(Some(2), RuleTo::Zone(1), proto::ICMP, true) },
        // ... and nothing else of the guest may use port 80 outside.
        Rule { dport: Some((80, 80)), ..rule(Some(2), RuleTo::Any, proto::TCP, false) },
        // Never reached for guest port 80: the rule above matched first.
        Rule { dport: Some((80, 80)), ..rule(Some(2), RuleTo::Zone(0), proto::TCP, true) },
    ]);
    let echo = icmp_echo(ICMP_ECHO_REQUEST, 9, 1);
    let mut f = to(GUEST_MAC, ipv4_frame(GUEST_HOST, nas, PROTO_ICMP, 64, &echo));
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, .. }), "accept rule opens it");
    let mut f = to(GUEST_MAC, ipv4_frame(GUEST_HOST, HOST, PROTO_ICMP, 64, &echo));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Firewall), "another LAN host: zones");
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, SERVER, 7000, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Firewall), "drop rule beats the zone");
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, SERVER, 7001, 443, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: WAN, .. }), "443: zones");
    assert_eq!(fw.rule_hits, [1, 1, 0]);
    // Tracked flows are not re-checked: the reply of the NAS ping passes.
    let mut r = to(LAN_MAC, ipv4_frame(nas, GUEST_HOST, PROTO_ICMP, 64, &icmp_echo(ICMP_ECHO_REPLY, 9, 1)));
    assert!(matches!(run(&mut fw, 1, LAN, &mut r), Verdict::Forward { egress: GUEST, .. }));
    assert_eq!(fw.rule_hits, [1, 1, 0]);
    // A new policy starts the counters again.
    with_rules(&mut fw, vec![]);
    assert!(fw.rule_hits.is_empty());
}

#[test]
fn rules_to_the_router_and_replies_to_its_own_clients() {
    let mut fw = router();
    zoned(&mut fw);
    with_rules(&mut fw, vec![
        // The guest may reach the web interface after all ...
        Rule { dport: Some((80, 80)), ..rule(Some(2), RuleTo::Router, proto::TCP, true) },
        // ... and the WAN nothing at all on the router.
        rule(Some(0), RuleTo::Router, proto::ANY, false),
    ]);
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 5000, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Local, "accept rule beats the zone's input");
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 5000, 22, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Input), "other ports: zone input");
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5000, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(DropReason::Input), "drop rule on the WAN");
    // Replies to the router's own clients still pass: DNS upstream,
    // the DHCP client, ICMP errors.
    let d = udp_datagram(SERVER, ROUTER_WAN, 53, 65_100, b"answer");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_UDP, 64, &d));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local, "DNS upstream reply");
    let d = udp_datagram(GW, ROUTER_WAN, 67, 68, b"offer");
    let mut f = to(WAN_MAC, ipv4_frame(GW, ROUTER_WAN, PROTO_UDP, 64, &d));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local, "DHCP client");
    let mut f = to(WAN_MAC, ipv4_frame(GW, ROUTER_WAN, PROTO_ICMP, 64, &icmp_echo(ICMP_ECHO_REPLY, 3, 1)));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local, "echo reply");
    assert_eq!(fw.rule_hits, [1, 1]);
}

// ---- port forwards (docs/config-v2.md §3) ---------------------------

const NAS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

fn fwd(lo: u16, hi: u16, to_port: Option<u16>, src: Option<(Ipv4Addr, u8)>, hairpin: bool) -> PortForward {
    PortForward { protos: proto::TCP, lo, hi, to: NAS, to_port, src, hairpin }
}

fn with_forwards(fw: &mut Forwarder, forwards: Vec<PortForward>) {
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b001],
        input: vec![None, None],
        forwards,
        ..Policy::default()
    }));
}

fn ports(f: &[u8]) -> (Ipv4Addr, u16, Ipv4Addr, u16) {
    let v = view(f);
    (v.src(f), wire::get16(f, v.l4), v.dst(f), wire::get16(f, v.l4 + 2))
}

#[test]
fn port_forward_from_the_wan_both_ways() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5555, 8443, TCP_SYN);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, WAN, &mut f) else {
        panic!("not forwarded")
    };
    assert_eq!((egress, next_hop), (LAN, NAS));
    assert_eq!(ports(&f[..len]), (SERVER, 5555, NAS, 443), "destination translated");
    assert!(checksums_ok(&f[..len]));
    let mut r = tcp_frame(LAN_MAC, NAS, SERVER, 443, 5555, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 1, LAN, &mut r) else {
        panic!("reply not forwarded")
    };
    assert_eq!(ports(&r[..len]), (ROUTER_WAN, 8443, SERVER, 5555), "answers from the WAN address");
    assert!(checksums_ok(&r[..len]));
    assert_eq!(fw.forward_hits, [1]);
    // Other ports: the router's own (local), never the NAS.
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5556, 8444, TCP_SYN);
    assert_eq!(run(&mut fw, 2, WAN, &mut f), Verdict::Local);
    // UDP is not forwarded by a TCP forward.
    let d = udp_datagram(SERVER, ROUTER_WAN, 5557, 8443, b"x");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_UDP, 64, &d));
    assert_eq!(run(&mut fw, 3, WAN, &mut f), Verdict::Local);
}

/// "Everything" forwarded: the DHCP client still hears its server.
#[test]
fn a_port_forward_leaves_the_dhcp_client_its_answers() {
    let mut fw = router();
    with_forwards(&mut fw, vec![PortForward { protos: proto::UDP, ..fwd(1, 59999, None, None, true) }]);
    let mut from = |ingress, sport, dport| {
        let d = udp_datagram(SERVER, ROUTER_WAN, sport, dport, b"x");
        run(&mut fw, 0, ingress, &mut to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_UDP, 64, &d)))
    };
    assert_eq!(from(WAN, 67, 68), Verdict::Local);
    for (sport, dport) in [(67, 69), (68, 67), (5555, 68)] {
        assert!(matches!(from(WAN, sport, dport), Verdict::Forward { egress: LAN, .. }), "{sport} -> {dport}");
    }
}

#[test]
fn port_forward_source_restriction_and_ranges() {
    let mut fw = router();
    let only = Some((Ipv4Addr::new(198, 51, 100, 0), 24));
    with_forwards(&mut fw, vec![fwd(8000, 8010, Some(9000), only, false)]);
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5555, 8005, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 0, WAN, &mut f) else { panic!() };
    assert_eq!(ports(&f[..len]).3, 9005, "the range maps onto 9000..");
    let other = Ipv4Addr::new(192, 0, 2, 9);
    let mut f = tcp_frame(WAN_MAC, other, ROUTER_WAN, 5555, 8005, TCP_SYN);
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Local, "not from the allowed prefix");
    // Same ports without to_port.
    with_forwards(&mut fw, vec![fwd(8000, 8010, None, None, false)]);
    let mut f = tcp_frame(WAN_MAC, other, ROUTER_WAN, 5555, 8007, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 0, WAN, &mut f) else { panic!() };
    assert_eq!(ports(&f[..len]).3, 8007);
}

#[test]
fn wan_sources_of_our_own_networks_are_spoofed() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    let syn = |src| tcp_frame(WAN_MAC, src, ROUTER_WAN, 5555, 8443, TCP_SYN);
    // A LAN address, the router's own LAN address and loopback: dropped
    // before the port forward, the router's stack or conntrack see them.
    for src in [HOST, ROUTER_LAN, Ipv4Addr::new(127, 0, 0, 1)] {
        assert_eq!(run(&mut fw, 0, WAN, &mut syn(src)), Verdict::Drop(DropReason::Spoofed), "{src}");
    }
    let mut f = tcp_frame(WAN_MAC, HOST, ROUTER_WAN, 5555, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(DropReason::Spoofed), "to the router too");
    assert_eq!(fw.forward_hits, [0]);
    // Other private sources (an ISP's 10.x gateway) and the internet pass.
    for src in [Ipv4Addr::new(10, 11, 5, 146), SERVER] {
        assert!(matches!(run(&mut fw, 1, WAN, &mut syn(src)), Verdict::Forward { .. }), "{src}");
    }
    assert_eq!(fw.forward_hits, [2]);
    // The same source from the LAN is fine (hairpin).
    let mut f = tcp_frame(LAN_MAC, HOST, ROUTER_WAN, 5556, 8443, TCP_SYN);
    assert!(matches!(run(&mut fw, 2, LAN, &mut f), Verdict::Forward { .. }));
    // Switched off (the lab's negative control): forwarded.
    fw.wan_antispoof = false;
    assert!(matches!(run(&mut fw, 3, WAN, &mut syn(HOST)), Verdict::Forward { .. }));
}

#[test]
fn source_ports_are_kept_and_parity_always() {
    use crate::conntrack::Conntrack;
    let shards = 16;
    let tables: Vec<_> = (0..shards).map(|k| Conntrack::new_shard(1000, 42, shards as u16, k as u16)).collect();
    let mut tables = tables;
    let mut out = |host: Ipv4Addr, sport: u16| {
        let k = endpoint_shard(PROTO_UDP, host, sport, shards, 42);
        let id = tables[k].create(0, crate::conntrack::Tuple { proto: PROTO_UDP, src: host, sport, dst: SERVER, dport: 3478 }, Some(ROUTER_WAN), 0).unwrap();
        let port = tables[k].get(id).unwrap().reply.dport;
        // A reply from the WAN finds the shard by the port.
        assert_eq!(port as usize % shards, k);
        port
    };
    // In the NAT range (Windows / macOS 49152-, Linux 32768-): kept.
    for sport in [10_000, 33_333, 49_152, 51_234, 59_999] {
        assert_eq!(out(HOST, sport), sport, "kept");
    }
    // Taken by another host: another port, of the same parity (RFC 4787 REQ-4).
    let p = out(Ipv4Addr::new(192, 168, 1, 101), 51_234);
    assert_ne!(p, 51_234);
    assert_eq!(p % 2, 0);
    // Outside the range (cannot be kept): parity still, and hosts
    // on one fixed port spread over the shards.
    for sport in [123u16, 500, 60_001, 65_534] {
        assert_eq!(out(HOST, sport) % 2, sport % 2, "{sport}");
    }
    let spread: alloc::collections::BTreeSet<_> =
        (1..=40u8).map(|h| endpoint_shard(PROTO_UDP, Ipv4Addr::new(192, 168, 1, h), 123, shards, 42)).collect();
    assert!(spread.len() >= 6 && spread.iter().all(|k| k % 2 == 1), "{spread:?}");
}

#[test]
fn martians_are_never_forwarded() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    let n = |fw: &Forwarder| fw.stats.drops[DropReason::Martian.index()];
    // From the LAN to bogus destinations: not NATed out to the ISP.
    for dst in [Ipv4Addr::new(0, 1, 2, 3), Ipv4Addr::new(127, 0, 0, 9), Ipv4Addr::new(169, 254, 7, 7), Ipv4Addr::new(240, 0, 0, 7)] {
        let mut f = tcp_frame(LAN_MAC, HOST, dst, 5000, 80, TCP_SYN);
        assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Martian), "{dst}");
    }
    // From the WAN to a port forward with bogus sources.
    let syn = |src| tcp_frame(WAN_MAC, src, ROUTER_WAN, 5555, 8443, TCP_SYN);
    for src in [Ipv4Addr::new(0, 0, 0, 9), Ipv4Addr::new(169, 254, 1, 1), Ipv4Addr::new(224, 0, 0, 5), Ipv4Addr::new(250, 1, 1, 1)] {
        assert_eq!(run(&mut fw, 0, WAN, &mut syn(src)), Verdict::Drop(DropReason::Martian), "{src}");
    }
    assert_eq!(n(&fw), 8);
    assert_eq!(fw.forward_hits, [0]);
    // Private and shared sources from the WAN are not martians (an
    // ISP's routers, a CGNAT gateway).
    for src in [Ipv4Addr::new(10, 11, 5, 146), Ipv4Addr::new(100, 64, 0, 1), Ipv4Addr::new(172, 16, 0, 1)] {
        assert!(matches!(run(&mut fw, 1, WAN, &mut syn(src)), Verdict::Forward { .. }), "{src}");
    }
    // A unicast packet in a broadcast frame (RFC 1812 §5.3.4).
    let mut f = tcp_frame([0xff; 6], HOST, SERVER, 5001, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Martian));
    // To the router itself: its stack decides (DHCP from 0.0.0.0).
    let mut f = udp_frame([0xff; 6], Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::BROADCAST, 68, 67);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local);
    // Switched off (the lab's negative control): forwarded.
    fw.martians = false;
    let mut f = tcp_frame(LAN_MAC, HOST, Ipv4Addr::new(240, 0, 0, 7), 5002, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
}

#[test]
fn no_icmp_error_to_a_broadcast_source() {
    // RFC 1812 §4.3.2.7: an expiring packet from the LAN's directed
    // broadcast address (forged; anti-spoofing off to reach here)
    // draws no time exceeded.
    let mut fw = router();
    fw.lan_antispoof = false;
    fw.martians = false;
    let bcast = Ipv4Addr::new(192, 168, 1, 255);
    let seg = udp_datagram(bcast, SERVER, 5000, 33434, b"x");
    let mut f = to(LAN_MAC, ipv4_frame(bcast, SERVER, PROTO_UDP, 1, &seg));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Martian));
    assert_eq!(fw.stats.icmp_errors_sent, 0);
}

#[test]
fn hashed_ports_control_brings_back_the_old_shards() {
    // nat_keep_ports=0: a LAN endpoint's shard by hash, so its port is
    // in its shard (keepable) about 1 time in 16, not always.
    let keep = ShardHints::default();
    let hashed = ShardHints { hashed_ports: true, ..keep };
    let (mut kept, mut by_hash) = (0, 0);
    for sport in 50_000..50_064u16 {
        let f = udp_frame(LAN_MAC, HOST, SERVER, sport, 3478);
        let f = &f[..f.len() - 64];
        kept += (shard_of(Role::Lan, f, 16, 42, &keep) == sport as usize % 16) as usize;
        by_hash += (shard_of(Role::Lan, f, 16, 42, &hashed) == sport as usize % 16) as usize;
    }
    assert_eq!(kept, 64);
    assert!(by_hash < 16, "{by_hash}");
}

#[test]
fn napt_never_takes_the_routers_own_udp_ports() {
    // WireGuard listens on 51820 at the WAN address (net::wg takes those
    // datagrams before the forwarder): a LAN host's mapping must not
    // get it, else its replies go to WireGuard.
    let mut fw = router();
    zoned(&mut fw);
    fw.set_policy(Some(Policy { forward: vec![0, 0b111, 0b011], router_udp: vec![51_820], ..Policy::default() }));
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 51_820, 3478);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    let nat = ports(&f[..len]).1;
    assert_ne!(nat, 51_820);
    // Without the reservation the port is kept (control).
    fw.set_policy(Some(Policy { forward: vec![0, 0b111, 0b011], ..Policy::default() }));
    let mut f = udp_frame(LAN_MAC, Ipv4Addr::new(192, 168, 1, 102), SERVER, 51_820, 3478);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!(ports(&f[..len]).1, 51_820);
}

#[test]
fn policy_timeouts_reach_both_tables() {
    let mut fw = router();
    zoned(&mut fw);
    let t = crate::conntrack::Timeouts { udp: 5_000, ..Default::default() };
    fw.set_policy(Some(Policy { forward: vec![0, 0b111, 0b011], timeouts: t, ..Policy::default() }));
    assert_eq!((fw.ct.timeouts(), fw.ct6.timeouts()), (&t, &t));
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40000, 3478);
    assert!(matches!(run(&mut fw, 100, LAN, &mut f), Verdict::Forward { .. }));
    assert!(fw.ct.iter().all(|c| c.expires == 100 + 5_000));
    // No policy: the defaults again.
    fw.set_policy(None);
    assert_eq!(fw.ct.timeouts(), &crate::conntrack::Timeouts::default());
}

#[test]
fn lan_sources_outside_the_network_are_spoofed() {
    let mut fw = router();
    zoned(&mut fw);
    fw.set_policy(Some(Policy { forward: vec![0, 0b111, 0b011], ..Policy::default() }));
    // Another network's address, an outside one, and martians: never
    // forwarded, neither out of the WAN nor to another network.
    for src in [GUEST_HOST, SERVER, LAB_HOST, Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(240, 0, 0, 1)] {
        for dst in [SERVER, GUEST_HOST] {
            let mut f = tcp_frame(LAN_MAC, src, dst, 5000, 80, TCP_SYN);
            assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Spoofed), "{src} → {dst}");
        }
    }
    assert!(fw.ct.is_empty(), "no connection for a spoofed source");
    // To the router itself: its stack decides (DHCP from 0.0.0.0).
    let mut f = udp_frame(LAN_MAC, Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::BROADCAST, 68, 67);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local);
    // Its own subnet passes; a routed subnet through it too, once routed.
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 5000, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    fw.set_static_routes(&[LAB]);
    let mut f = tcp_frame(LAN_MAC, LAB_HOST, SERVER, 5000, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    // The routed subnet from another network: not through that one.
    let mut f = tcp_frame(GUEST_MAC, LAB_HOST, SERVER, 5001, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Spoofed));
    // Switched off (the lab's negative control): forwarded.
    fw.lan_antispoof = false;
    let mut f = tcp_frame(LAN_MAC, Ipv4Addr::new(203, 0, 113, 77), SERVER, 5002, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
}

const LAB_GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
const LAB_HOST: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 5);
const LAB: (Ipv4Addr, u8, Ipv4Addr) = (Ipv4Addr::new(10, 30, 0, 0), 24, LAB_GW);

#[test]
fn static_routes_go_through_their_router() {
    let mut fw = router();
    zoned(&mut fw);
    fw.set_static_routes(&[LAB, (Ipv4Addr::new(10, 31, 0, 0), 16, Ipv4Addr::new(172, 16, 0, 1))]);
    // Only the one whose router is on a connected subnet.
    let statics: Vec<_> = fw.routes.iter().filter(|r| r.kind == RouteKind::Static).copied().collect();
    assert_eq!(statics.len(), 1);
    assert_eq!((statics[0].prefix, statics[0].len, statics[0].egress, statics[0].gateway), (LAB.0, 24, LAN, Some(LAB_GW)));
    // Guest → the routed subnet: out on the LAN to its router (no NAT).
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, LAB_HOST, 5000, 80, TCP_SYN);
    fw.set_policy(Some(Policy { forward: vec![0, 0b111, 0b011], ..Policy::default() }));
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, GUEST, &mut f) else { panic!() };
    assert_eq!((egress, next_hop), (LAN, LAB_GW));
    assert_eq!(view(&f[..len]).src(&f), GUEST_HOST);
    // A routed host to the internet: masqueraded; the reply goes back to its router.
    let mut f = tcp_frame(LAN_MAC, LAB_HOST, SERVER, 7000, 80, TCP_SYN);
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!(egress, WAN);
    let v = view(&f[..len]);
    let port = wire::get16(&f, v.l4);
    let mut r = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 80, port, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress, next_hop, .. } = run(&mut fw, 1, WAN, &mut r) else { panic!() };
    assert_eq!((egress, next_hop), (LAN, LAB_GW));
    // From the LAN itself: back out the same link, not ours to forward.
    let mut f = tcp_frame(LAN_MAC, HOST, LAB_HOST, 5001, 80, TCP_SYN);
    assert_eq!(run(&mut fw, 2, LAN, &mut f), Verdict::Drop(DropReason::Hairpin));
}

#[test]
fn static_routes_follow_their_routers_subnet() {
    let mut fw = router();
    fw.set_static_routes(&[LAB]);
    let lab = |fw: &Forwarder| fw.routes.lookup(LAB_HOST).map(|r| (r.kind, r.egress));
    assert_eq!(lab(&fw), Some((RouteKind::Static, LAN)));
    // The LAN goes away: so does the route (the default takes over).
    fw.set_addr(LAN, None);
    assert_eq!(lab(&fw), Some((RouteKind::Default, WAN)));
    fw.set_addr(LAN, Some((ROUTER_LAN, 24)));
    assert_eq!(lab(&fw), Some((RouteKind::Static, LAN)));
    // A connected subnet with the same destination wins.
    fw.set_addr(LAN, Some((Ipv4Addr::new(10, 30, 0, 1), 24)));
    assert_eq!(lab(&fw), Some((RouteKind::Connected, LAN)));
    // Routes through the WAN's subnet.
    fw.set_static_routes(&[(Ipv4Addr::new(100, 64, 0, 0), 10, Ipv4Addr::new(203, 0, 113, 2))]);
    let r = fw.routes.lookup(Ipv4Addr::new(100, 64, 1, 1)).unwrap();
    assert_eq!((r.kind, r.egress, r.gateway), (RouteKind::Static, WAN, Some(Ipv4Addr::new(203, 0, 113, 2))));
    fw.set_static_routes(&[]);
    assert!(fw.routes.iter().all(|r| r.kind != RouteKind::Static));
}

#[test]
fn routed_subnets_are_inside_for_antispoofing_and_recheck() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    let mut syn = tcp_frame(WAN_MAC, LAB_HOST, ROUTER_WAN, 5555, 8443, TCP_SYN);
    // Without the route it is an outside address (negative control).
    assert!(matches!(run(&mut fw, 0, WAN, &mut syn.clone()), Verdict::Forward { .. }));
    fw.set_static_routes(&[LAB]);
    assert_eq!(run(&mut fw, 1, WAN, &mut syn), Verdict::Drop(DropReason::Spoofed));
    // A routed host's connection out survives a recheck under the same
    // policy (it came in on the LAN, not the WAN).
    let mut f = tcp_frame(LAN_MAC, LAB_HOST, SERVER, 7000, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 2, LAN, &mut f), Verdict::Forward { .. }));
    assert_eq!(fw.recheck(), 0);
    // Shard hints: a flow from a network to the routed subnet is a pair.
    let internal = [(ROUTER_LAN, 24u8), (Ipv4Addr::new(10, 20, 0, 1), 24)];
    let routed = [(LAB.0, 24u8)];
    let there = tcp_frame(GUEST_MAC, GUEST_HOST, LAB_HOST, 5000, 80, TCP_SYN);
    let back = tcp_frame(LAN_MAC, LAB_HOST, GUEST_HOST, 80, 5000, TCP_SYN | TCP_ACK);
    let hints = ShardHints { internal: &internal, routed: &routed, ..Default::default() };
    let (a, b) = (shard_of(Role::Lan, &there[..there.len() - 64], 16, 42, &hints), shard_of(Role::Lan, &back[..back.len() - 64], 16, 42, &hints));
    assert_eq!(a, b);
}

#[test]
fn wan_overlapping_a_network_keeps_its_own_subnet() {
    let mut fw = router();
    // A misconfigured WAN in the LAN's /24: its neighbours still reach us.
    fw.set_addr(WAN, Some((Ipv4Addr::new(192, 168, 1, 250), 24)));
    let mut f = tcp_frame(WAN_MAC, HOST, Ipv4Addr::new(192, 168, 1, 250), 5555, 80, TCP_SYN);
    assert_ne!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(DropReason::Spoofed));
}

#[test]
fn hairpin_through_the_wan_address() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    let mut f = tcp_frame(LAN_MAC, HOST, ROUTER_WAN, 40_001, 8443, TCP_SYN);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!("hairpin not forwarded")
    };
    assert_eq!((egress, next_hop), (LAN, NAS), "back out of the LAN");
    let (src, sport, dst, dport) = ports(&f[..len]);
    assert_eq!((src, dst, dport), (ROUTER_LAN, NAS, 443), "from the router, so the NAS answers through it");
    assert!(checksums_ok(&f[..len]));
    let mut r = tcp_frame(LAN_MAC, NAS, ROUTER_LAN, 443, sport, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress: LAN, next_hop, len, .. } = run(&mut fw, 1, LAN, &mut r) else {
        panic!("hairpin reply not forwarded")
    };
    assert_eq!(next_hop, HOST);
    assert_eq!(ports(&r[..len]), (ROUTER_WAN, 8443, HOST, 40_001), "looks like the WAN address answered");
    assert!(checksums_ok(&r[..len]));
    // Without hairpin: the router's own address (local).
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, false)]);
    let mut f = tcp_frame(LAN_MAC, HOST, ROUTER_WAN, 40_002, 8443, TCP_SYN);
    assert_eq!(run(&mut fw, 2, LAN, &mut f), Verdict::Local);
}

#[test]
fn napt_never_takes_a_forwarded_port() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(20_000, 20_010, None, None, false)]);
    // Port preservation would keep 20005; it is forwarded.
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 20_005, 80, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    let p = ports(&f[..len]).1;
    assert!(!(20_000..=20_010).contains(&p), "NAT port {p} is forwarded");
    // Control: without the forward it keeps its port.
    let mut fw = router();
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 20_005, 80, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!(ports(&f[..len]).1, 20_005);
}

/// A forward limited by `src` is no way into its target for a zone the
/// firewall keeps out; hosts that may reach the target keep hairpin.
#[test]
fn hairpin_with_src_needs_the_zone_or_the_address() {
    let mut fw = router();
    zoned(&mut fw);
    fw.set_zone(GUEST, 2);
    let office = Some((Ipv4Addr::new(198, 51, 100, 0), 24));
    let guests = Some((Ipv4Addr::new(10, 20, 0, 0), 24));
    let policy = |src, rules| Policy {
        forward: vec![0, 0b101, 0b001],
        input: vec![Some(0), None, Some(0)],
        forwards: vec![fwd(8443, 8443, Some(443), src, true)],
        rules,
        ..Policy::default()
    };
    let syn = |fw: &mut Forwarder, ifx, mac, src| {
        let v = run(fw, 0, ifx, &mut tcp_frame(mac, src, ROUTER_WAN, 5000, 8443, TCP_SYN));
        matches!(v, Verdict::Forward { egress: LAN, next_hop: NAS, .. })
    };
    let accept = |port| Rule { dport: Some((port, port)), action: Action::Accept, ..rule(Some(2), RuleTo::Zone(1), proto::TCP, true) };
    // (src, rules, guest gets in)
    for (src, rules, guest) in [
        (None, vec![], true), // open to the internet: to the guests too
        (office, vec![], false),
        (guests, vec![], true),
        (office, vec![accept(443)], true), // the target's port
        (office, vec![accept(8443)], false),
    ] {
        fw.set_policy(Some(policy(src, rules)));
        fw.recheck();
        assert!(syn(&mut fw, LAN, LAN_MAC, HOST), "the target's own zone, {src:?}");
        assert_eq!(syn(&mut fw, GUEST, GUEST_MAC, GUEST_HOST), guest, "guest, {src:?}");
        assert!(src != office || !syn(&mut fw, WAN, WAN_MAC, Ipv4Addr::new(192, 0, 2, 5)), "outside src");
    }
    // A tracked guest connection ends when the forward gets a src.
    fw.set_policy(Some(policy(None, vec![])));
    assert!(syn(&mut fw, GUEST, GUEST_MAC, GUEST_HOST));
    fw.set_policy(Some(policy(office, vec![])));
    assert_eq!(fw.recheck(), 1);
}

#[test]
fn forwarded_and_hairpin_connections_keep_one_shard() {
    let forwards = [fwd(8443, 8443, Some(443), None, true)];
    let internal = [(ROUTER_LAN, 24)];
    let hints = ShardHints { internal: &internal, routed: &[], wan: Some(ROUTER_WAN), forwards: &forwards, redirects: &[], hashed_ports: false };
    let mut fws = shards();
    for fw in &mut fws {
        with_forwards(fw, forwards.to_vec());
    }
    for i in 0..32u16 {
        // From the WAN.
        let client = Ipv4Addr::new(198, 51, 100, 1 + i as u8);
        let mut f = tcp_frame(WAN_MAC, client, ROUTER_WAN, 30_000 + i, 8443, TCP_SYN);
        let len = f.len() - 64;
        let k = shard_of(Role::Wan, &f[..len], SHARDS, 42, &hints);
        assert!(matches!(fws[k].process(0, WAN, &mut f, len), Verdict::Forward { egress: LAN, .. }));
        let mut r = tcp_frame(LAN_MAC, NAS, client, 443, 30_000 + i, TCP_SYN | TCP_ACK);
        let len = r.len() - 64;
        assert_eq!(shard_of(Role::Lan, &r[..len], SHARDS, 42, &hints), k, "DNAT reply {i}");
        assert!(matches!(fws[k].process(1, LAN, &mut r, len), Verdict::Forward { egress: WAN, .. }));
        // Hairpin.
        let host = Ipv4Addr::new(192, 168, 1, 100 + (i % 50) as u8);
        let mut f = tcp_frame(LAN_MAC, host, ROUTER_WAN, 31_000 + i, 8443, TCP_SYN);
        let len = f.len() - 64;
        let k = shard_of(Role::Lan, &f[..len], SHARDS, 42, &hints);
        let Verdict::Forward { len, .. } = fws[k].process(0, LAN, &mut f, len) else { panic!("hairpin {i}") };
        let natport = ports(&f[..len]).1;
        let mut r = tcp_frame(LAN_MAC, NAS, ROUTER_LAN, 443, natport, TCP_SYN | TCP_ACK);
        let len = r.len() - 64;
        assert_eq!(shard_of(Role::Lan, &r[..len], SHARDS, 42, &hints), k, "hairpin reply {i}");
        assert!(matches!(fws[k].process(1, LAN, &mut r, len), Verdict::Forward { egress: LAN, .. }));
    }
}

#[test]
fn forward_target_goes_out_from_its_forwarded_port() {
    let mut fw = router();
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    // The NAS opens a connection from its forwarded port 443: it leaves
    // from WAN :8443 (reserved for everyone else), not a NAPT port.
    let mut f = tcp_frame(LAN_MAC, NAS, SERVER, 443, 6881, TCP_SYN);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!("out") };
    assert_eq!(ports(&f[..len]), (ROUTER_WAN, 8443, SERVER, 6881));
    // The peer now connects to the forward from that same port: the
    // same connection, delivered (it used to clash: dropped).
    let mut r = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 6881, 8443, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress: LAN, len, .. } = run(&mut fw, 1, WAN, &mut r) else { panic!("in") };
    assert_eq!(ports(&r[..len]), (SERVER, 6881, NAS, 443));
    assert_eq!(fw.ct.stats.clashes, 0);
    // Its other ports, and other hosts, still get NAPT ports.
    let mut f = tcp_frame(LAN_MAC, NAS, SERVER, 444, 6881, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 2, LAN, &mut f) else { panic!() };
    assert!((10_000..40_000).contains(&ports(&f[..len]).1));
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 443, 6881, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 3, LAN, &mut f) else { panic!() };
    assert_ne!(ports(&f[..len]).1, 8443, "the reserved port only for the target");
}

#[test]
fn a_clash_is_not_a_full_table() {
    let mut fw = router();
    // The NAS goes out before the forward exists: a NAPT port.
    let mut f = tcp_frame(LAN_MAC, NAS, SERVER, 443, 6881, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    with_forwards(&mut fw, vec![fwd(8443, 8443, Some(443), None, true)]);
    // The peer connects to the new forward: its DNAT reply tuple is the
    // tracked connection's original one.
    let mut r = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 6881, 8443, TCP_SYN);
    assert_eq!(run(&mut fw, 1, WAN, &mut r), Verdict::Drop(DropReason::Clash));
    assert_eq!((fw.ct.stats.clashes, fw.ct.stats.table_full), (1, 0));
}

#[test]
fn a_host_at_its_limit_is_not_a_full_table() {
    let mut fw = router();
    fw.set_conn_budget(crate::conntrack::Budget::with_host_limit(100, 2, 7));
    // Two answered UDP connections from the host, then a third.
    for port in [5000, 5001] {
        let d = udp_datagram(HOST, SERVER, port, 53, b"q");
        let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &d));
        assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
        let (id, _) = fw.ct.iter_ids().find(|(_, c)| c.orig.sport == port).map(|(id, c)| (id, c.clone())).unwrap();
        fw.ct.update(0, id, crate::conntrack::Dir::Reply, 0, 10);
    }
    let d = udp_datagram(HOST, SERVER, 5002, 53, b"q");
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &d));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::HostLimit));
    assert_eq!((fw.ct.stats.host_limit, fw.ct.stats.table_full), (1, 0));
    // Another host still gets in.
    let d = udp_datagram(NAS, SERVER, 5002, 53, b"q");
    let mut f = to(LAN_MAC, ipv4_frame(NAS, SERVER, PROTO_UDP, 64, &d));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
}

#[test]
fn a_full_table_refuses_new_connections_of_both_families() {
    let mut fw = router6f();
    fw.set_conn_budget(crate::conntrack::Budget::new(2));
    let v4 = |fw: &mut Forwarder, now: u64, port: u16| {
        let d = udp_datagram(HOST, SERVER, port, 53, b"q");
        run(fw, now, LAN, &mut to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &d)))
    };
    let v6 = |fw: &mut Forwarder, now: u64, port: u16| {
        run(fw, now, LAN, &mut frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, port, 53, b"q")))
    };
    // One of each, answered: neither may be dropped for a new one.
    assert!(matches!(v4(&mut fw, 0, 5000), Verdict::Forward { .. }));
    assert!(matches!(v6(&mut fw, 0, 5000), Verdict::Forward6 { .. }));
    let id = fw.ct.iter_ids().next().unwrap().0;
    fw.ct.update(0, id, crate::conntrack::Dir::Reply, 0, 10);
    let id = fw.ct6.iter_ids().next().unwrap().0;
    fw.ct6.update(0, id, crate::conntrack::Dir::Reply, 0, 10);
    assert_eq!(v4(&mut fw, 1, 5001), dropped(DropReason::TableFull));
    assert_eq!(v6(&mut fw, 1, 5001), dropped(DropReason::TableFull));
    // The tracked ones go on, and once they expired there is room.
    assert!(matches!(v4(&mut fw, 2, 5000), Verdict::Forward { .. }));
    assert!(matches!(v6(&mut fw, 2, 5000), Verdict::Forward6 { .. }));
    let later = 2 + crate::conntrack::timeout::UDP_STREAM;
    assert_eq!(fw.expire(later), 2);
    assert!(matches!(v4(&mut fw, later, 5001), Verdict::Forward { .. }));
    assert!(matches!(v6(&mut fw, later, 5001), Verdict::Forward6 { .. }));
}

#[test]
fn an_expiry_pass_bounds_both_families_together() {
    let mut fw = router6f();
    for port in 5000..5003 {
        let d = udp_datagram(HOST, SERVER, port, 53, b"q");
        run(&mut fw, 0, LAN, &mut to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &d)));
        run(&mut fw, 0, LAN, &mut frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, port, 53, b"q")));
    }
    assert_eq!((fw.ct.len(), fw.ct6.len()), (3, 3));
    let now = crate::conntrack::timeout::UDP_WELL_KNOWN;
    assert_eq!(fw.expire_some(now - 1, 4), 0, "none is due yet");
    assert_eq!((fw.expire_some(now, 4), fw.ct.len() + fw.ct6.len()), (4, 2));
    assert_eq!((fw.expire_some(now, 4), fw.ct.len() + fw.ct6.len()), (2, 0));
}

#[test]
fn an_ipv6_host_at_its_limit_is_not_a_full_table() {
    let mut fw = router6f();
    fw.set_conn_budget(crate::conntrack::Budget::with_host_limit(100, 2, 7));
    let out = |fw: &mut Forwarder, ifx: IfIndex, mac: Mac, src: &str| {
        run(fw, 0, ifx, &mut frame6(mac, src, S6, 64, PROTO_UDP, &udp6(src, S6, 5000, 53, b"q")))
    };
    // Two privacy addresses of the LAN's /64 are one host.
    for src in ["2001:db8:100::a", "2001:db8:100::b"] {
        assert!(matches!(out(&mut fw, LAN, LAN_MAC, src), Verdict::Forward6 { .. }));
    }
    let ids: Vec<_> = fw.ct6.iter_ids().map(|(id, _)| id).collect();
    for id in ids {
        fw.ct6.update(0, id, crate::conntrack::Dir::Reply, 0, 10);
    }
    assert_eq!(out(&mut fw, LAN, LAN_MAC, "2001:db8:100::c"), dropped(DropReason::HostLimit));
    assert_eq!((fw.ct6.stats.host_limit, fw.ct6.stats.table_full), (1, 0));
    // The guest network is another one.
    assert!(matches!(out(&mut fw, GUEST, GUEST_MAC, G6), Verdict::Forward6 { .. }));
}

#[test]
fn forward_target_going_out_keeps_one_shard() {
    let forwards = [PortForward { protos: proto::TCP | proto::UDP, ..fwd(8443, 8443, Some(443), None, true) }];
    let internal = [(ROUTER_LAN, 24)];
    let hints = ShardHints { internal: &internal, routed: &[], wan: Some(ROUTER_WAN), forwards: &forwards, redirects: &[], hashed_ports: false };
    let mut fws = shards();
    for fw in &mut fws {
        with_forwards(fw, forwards.to_vec());
    }
    for i in 0..32u16 {
        let peer = Ipv4Addr::new(198, 51, 100, 1 + i as u8);
        let d = udp_datagram(NAS, peer, 443, 6881 + i, b"q");
        let mut f = to(LAN_MAC, ipv4_frame(NAS, peer, PROTO_UDP, 64, &d));
        let len = f.len() - 64;
        let k = shard_of(Role::Lan, &f[..len], SHARDS, 42, &hints);
        let Verdict::Forward { len, .. } = fws[k].process(0, LAN, &mut f, len) else { panic!("out {i}") };
        assert_eq!(ports(&f[..len]).1, 8443, "from the forwarded port {i}");
        // The peer, to the forward: same shard, same connection.
        let d = udp_datagram(peer, ROUTER_WAN, 6881 + i, 8443, b"a");
        let mut r = to(WAN_MAC, ipv4_frame(peer, ROUTER_WAN, PROTO_UDP, 64, &d));
        let len = r.len() - 64;
        assert_eq!(shard_of(Role::Wan, &r[..len], SHARDS, 42, &hints), k, "peer {i}");
        let Verdict::Forward { egress: LAN, len, .. } = fws[k].process(1, WAN, &mut r, len) else { panic!("in {i}") };
        assert_eq!(ports(&r[..len]), (peer, 6881 + i, NAS, 443));
    }
    assert!(fws.iter().all(|f| f.ct.stats.clashes == 0));
    assert_eq!(fws.iter().map(|f| f.ct.len()).sum::<usize>(), 32, "one connection per peer");
}

/// An ICMP error (`kind`, `code`) from `src` to `dst` about the
/// translated frame `about`, received on an interface with `mac`.
fn icmp_about(mac: Mac, src: Ipv4Addr, dst: Ipv4Addr, kind: u8, code: u8, about: &[u8]) -> Vec<u8> {
    let mut icmp = vec![kind, code, 0, 0, 0, 0, 0x05, 0x78];
    icmp.extend_from_slice(&about[ETH_HDR..ETH_HDR + 28]);
    let c = wire::checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    to(mac, ipv4_frame(src, dst, PROTO_ICMP, 50, &icmp))
}

/// An ICMP error quoting a tracked flow passes only to that flow's end:
/// a guest the LAN talks to must not reach other LAN hosts with it.
#[test]
fn icmp_error_to_a_host_outside_its_flow_is_invalid() {
    let mut fw = router();
    zoned(&mut fw);
    let other = Ipv4Addr::new(192, 168, 1, 50);
    let quote = |src, dst, sport| ipv4_frame(src, dst, PROTO_UDP, 63, &udp_datagram(src, dst, sport, 80, b"q"));
    let mut f = to(LAN_MAC, quote(HOST, GUEST_HOST, 5000));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: GUEST, .. }));
    for kind in [ICMP_DEST_UNREACH, ICMP_TIME_EXCEEDED, wire::ICMP_PARAM_PROBLEM] {
        // To the flow's end (control), to another LAN host, and to the
        // flow's end about a flow nobody has.
        let mut e = icmp_about(GUEST_MAC, GUEST_HOST, HOST, kind, 0, &quote(HOST, GUEST_HOST, 5000));
        assert!(matches!(run(&mut fw, 1, GUEST, &mut e), Verdict::Forward { egress: LAN, next_hop: HOST, .. }));
        let mut e = icmp_about(GUEST_MAC, GUEST_HOST, other, kind, 0, &quote(HOST, GUEST_HOST, 5000));
        assert_eq!(run(&mut fw, 1, GUEST, &mut e), Verdict::Drop(DropReason::Invalid));
        let mut e = icmp_about(GUEST_MAC, GUEST_HOST, HOST, kind, 0, &quote(HOST, GUEST_HOST, 5001));
        assert_eq!(run(&mut fw, 1, GUEST, &mut e), Verdict::Drop(DropReason::Invalid));
    }
    // From the WAN about a masqueraded flow: to the WAN address only.
    syn_out(&mut fw);
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 40001, 80, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 1, LAN, &mut f) else { panic!() };
    let sent = f[..len].to_vec();
    let mut e = icmp_about(WAN_MAC, GW, ROUTER_WAN, ICMP_DEST_UNREACH, 4, &sent);
    assert!(matches!(run(&mut fw, 2, WAN, &mut e), Verdict::Forward { egress: LAN, next_hop: HOST, .. }));
    let mut e = icmp_about(WAN_MAC, GW, other, ICMP_DEST_UNREACH, 4, &sent);
    assert_eq!(run(&mut fw, 2, WAN, &mut e), Verdict::Drop(DropReason::Invalid));
}

#[test]
fn icmp_errors_about_forwarded_and_hairpin_connections_find_their_shard() {
    // Target port 444: even, the forwarded 8443 odd, so the blind control's
    // WAN shard (8443 % 16) never meets the target's (parity kept).
    let forwards = [fwd(8443, 8443, Some(444), None, true)];
    let internal = [(ROUTER_LAN, 24)];
    let hints = ShardHints { internal: &internal, routed: &[], wan: Some(ROUTER_WAN), forwards: &forwards, redirects: &[], hashed_ports: false };
    // Negative control: the hints without the forwards (the old
    // mapping) put some of them elsewhere.
    let blind = ShardHints { forwards: &[], ..hints };
    let mut missed = [0usize; 3];
    let mut fws = shards();
    for fw in &mut fws {
        with_forwards(fw, forwards.to_vec());
    }
    for i in 0..32u16 {
        // From the WAN: the NAS answers; a router on the way reports
        // "fragmentation needed" about that answer (PMTU discovery).
        let client = Ipv4Addr::new(198, 51, 100, 1 + i as u8);
        let mut f = tcp_frame(WAN_MAC, client, ROUTER_WAN, 30_000 + i, 8443, TCP_SYN);
        let len = f.len() - 64;
        let k = shard_of(Role::Wan, &f[..len], SHARDS, 42, &hints);
        assert!(matches!(fws[k].process(0, WAN, &mut f, len), Verdict::Forward { egress: LAN, .. }));
        let mut r = tcp_frame(LAN_MAC, NAS, client, 444, 30_000 + i, TCP_SYN | TCP_ACK);
        let len = r.len() - 64;
        let Verdict::Forward { egress: WAN, len, .. } = fws[k].process(1, LAN, &mut r, len) else {
            panic!("DNAT reply {i} not forwarded")
        };
        let mut e = icmp_about(WAN_MAC, GW, ROUTER_WAN, ICMP_DEST_UNREACH, 4, &r[..len]);
        let len = e.len() - 64;
        missed[0] += (shard_of(Role::Wan, &e[..len], SHARDS, 42, &blind) != k) as usize;
        assert_eq!(shard_of(Role::Wan, &e[..len], SHARDS, 42, &hints), k, "WAN error {i}");
        let Verdict::Forward { egress, next_hop, len, .. } = fws[k].process(2, WAN, &mut e, len) else {
            panic!("WAN error {i} not forwarded")
        };
        assert_eq!((egress, next_hop), (LAN, NAS));
        assert!(checksums_ok(&e[..len]));

        // Hairpin: the client reports an error about the answer it
        // got from the WAN address.
        let host = Ipv4Addr::new(192, 168, 1, 100 + (i % 50) as u8);
        let mut f = tcp_frame(LAN_MAC, host, ROUTER_WAN, 31_000 + i, 8443, TCP_SYN);
        let len = f.len() - 64;
        let k = shard_of(Role::Lan, &f[..len], SHARDS, 42, &hints);
        let Verdict::Forward { len, .. } = fws[k].process(0, LAN, &mut f, len) else { panic!("hairpin {i}") };
        let syn = f[..len].to_vec();
        let natport = ports(&syn).1;
        let mut r = tcp_frame(LAN_MAC, NAS, ROUTER_LAN, 444, natport, TCP_SYN | TCP_ACK);
        let len = r.len() - 64;
        let Verdict::Forward { len, .. } = fws[k].process(1, LAN, &mut r, len) else { panic!("hairpin reply {i}") };
        let mut e = icmp_about(LAN_MAC, host, ROUTER_WAN, ICMP_DEST_UNREACH, 3, &r[..len]);
        let len = e.len() - 64;
        missed[1] += (shard_of(Role::Lan, &e[..len], SHARDS, 42, &blind) != k) as usize;
        assert_eq!(shard_of(Role::Lan, &e[..len], SHARDS, 42, &hints), k, "hairpin client error {i}");
        let Verdict::Forward { egress, next_hop, .. } = fws[k].process(2, LAN, &mut e, len) else {
            panic!("hairpin client error {i} not forwarded")
        };
        assert_eq!((egress, next_hop), (LAN, NAS));

        // Hairpin: the NAS reports an error about the SYN it got from
        // the router's LAN address.
        let mut e = icmp_about(LAN_MAC, NAS, ROUTER_LAN, ICMP_DEST_UNREACH, 3, &syn);
        let len = e.len() - 64;
        missed[2] += (shard_of(Role::Lan, &e[..len], SHARDS, 42, &blind) != k) as usize;
        assert_eq!(shard_of(Role::Lan, &e[..len], SHARDS, 42, &hints), k, "target error {i}");
        let Verdict::Forward { egress, next_hop, .. } = fws[k].process(3, LAN, &mut e, len) else {
            panic!("target error {i} not forwarded")
        };
        assert_eq!((egress, next_hop), (LAN, host));
    }
    assert!(missed.iter().all(|&n| n > 0), "control: without the forwards each kind misses: {missed:?}");
}

// ---- reject: answered refusals ---------------------------------------

/// [`zoned`] with guest TCP 80 + UDP 161 to the WAN refused by `action`
/// and guest input `reject_input`.
fn rejecting(fw: &mut Forwarder, action: Action, reject_input: bool) {
    zoned(fw);
    let r = |protos, port| Rule { dport: Some((port, port)), action, ..rule(Some(2), RuleTo::Zone(0), protos, false) };
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b101, 0b001],
        input: vec![None, None, Some(svc::DHCP | svc::DNS)],
        reject_input: vec![false, false, reject_input],
        rules: vec![r(proto::TCP, 80), r(proto::UDP, 161)],
        ..Policy::default()
    }));
}

#[allow(clippy::too_many_arguments)]
fn tcp_seq_frame(mac: Mac, src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    let mut seg = tcp_segment(src, dst, sport, dport, flags, payload);
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[16..18].fill(0);
    let c = wire::l4_checksum(src, dst, PROTO_TCP, &seg);
    seg[16..18].copy_from_slice(&c.to_be_bytes());
    to(mac, ipv4_frame(src, dst, PROTO_TCP, 64, &seg))
}

fn rst_of(f: &[u8]) -> (Ipv4Addr, u16, Ipv4Addr, u16, u8, u32, u32) {
    let v = view(f);
    let g32 = |o: usize| u32::from_be_bytes(f[o..o + 4].try_into().unwrap());
    let (src, sport, dst, dport) = ports(f);
    (src, sport, dst, dport, f[v.l4 + 13], g32(v.l4 + 4), g32(v.l4 + 8))
}

#[test]
fn reject_rule_answers_forwarded_tcp_with_a_reset() {
    let mut fw = router();
    rejecting(&mut fw, Action::Reject, false);
    // A SYN: RST+ACK of seq + 1, from the server it went to.
    let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_000, 80, TCP_SYN, 1000, 0, b"");
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, GUEST, &mut f) else {
        panic!("SYN not answered")
    };
    assert_eq!((egress, next_hop), (GUEST, GUEST_HOST));
    assert_eq!(rst_of(&f[..len]), (SERVER, 80, GUEST_HOST, 40_000, wire::TCP_RST | TCP_ACK, 0, 1001));
    assert!(checksums_ok(&f[..len]));
    // A segment with ACK and data: RST with its ack as seq.
    let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_001, 80, TCP_ACK, 5, 777, b"data");
    let Verdict::Forward { len, .. } = run(&mut fw, 1, GUEST, &mut f) else { panic!("ACK not answered") };
    assert_eq!(rst_of(&f[..len]), (SERVER, 80, GUEST_HOST, 40_001, wire::TCP_RST, 777, 0));
    assert!(checksums_ok(&f[..len]));
    // Never a RST for a RST.
    let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_002, 80, wire::TCP_RST, 5, 0, b"");
    assert_eq!(run(&mut fw, 2, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    assert_eq!((fw.stats.rejected, fw.rule_hits[0]), (2, 3));
    assert!(fw.ct.is_empty(), "refused flows are not tracked");
    // Negative control: drop is silent.
    let mut fw = router();
    rejecting(&mut fw, Action::Drop, false);
    let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_000, 80, TCP_SYN, 1000, 0, b"");
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    assert_eq!(fw.stats.rejected, 0);
}

#[test]
fn reject_rule_answers_forwarded_udp_with_port_unreachable() {
    let mut fw = router();
    rejecting(&mut fw, Action::Reject, false);
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_161, 161);
    let orig = f[ETH_HDR..ETH_HDR + 28].to_vec();
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, GUEST, &mut f) else {
        panic!("not answered")
    };
    assert_eq!((egress, next_hop), (GUEST, GUEST_HOST));
    let v = view(&f[..len]);
    assert_eq!((v.src(&f), v.dst(&f), v.proto), (ROUTER_GUEST, GUEST_HOST, PROTO_ICMP));
    assert_eq!((f[v.l4], f[v.l4 + 1]), (ICMP_DEST_UNREACH, 3));
    assert_eq!(&f[v.l4 + 8..v.l4 + 36], &orig[..], "quotes the datagram");
    assert!(checksums_ok(&f[..len]));
    // Other ports are not rejected (zone: guest → WAN allowed).
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_162, 162);
    assert!(matches!(run(&mut fw, 1, GUEST, &mut f), Verdict::Forward { egress: WAN, .. }));
}

#[test]
fn reject_input_answers_unicast_only() {
    let mut fw = router();
    rejecting(&mut fw, Action::Reject, true);
    // TCP 22 to the router: RST from the router's address.
    let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 40_000, 22, TCP_SYN, 9, 0, b"");
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 0, GUEST, &mut f) else { panic!("TCP 22") };
    assert_eq!(egress, GUEST);
    assert_eq!(rst_of(&f[..len]), (ROUTER_GUEST, 22, GUEST_HOST, 40_000, wire::TCP_RST | TCP_ACK, 0, 10));
    // Another router address (the LAN's) answers as itself.
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, ROUTER_LAN, 40_001, 161);
    let Verdict::Forward { len, .. } = run(&mut fw, 1, GUEST, &mut f) else { panic!("UDP 161") };
    let v = view(&f[..len]);
    assert_eq!((v.src(&f), f[v.l4], f[v.l4 + 1]), (ROUTER_LAN, ICMP_DEST_UNREACH, 3));
    // Ping refused: port unreachable too.
    let mut f = to(GUEST_MAC, ipv4_frame(GUEST_HOST, ROUTER_GUEST, PROTO_ICMP, 64, &icmp_echo(ICMP_ECHO_REQUEST, 1, 1)));
    assert!(matches!(run(&mut fw, 2, GUEST, &mut f), Verdict::Forward { egress: GUEST, .. }), "ping");
    // Multicast, broadcast and ICMP errors: never answered.
    let mdns = Ipv4Addr::new(224, 0, 0, 251);
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, mdns, 5353, 5353);
    assert_eq!(run(&mut fw, 3, GUEST, &mut f), Verdict::Drop(DropReason::Input), "mDNS");
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, Ipv4Addr::new(10, 20, 0, 255), 40_002, 137);
    assert_eq!(run(&mut fw, 3, GUEST, &mut f), Verdict::Drop(DropReason::Input), "subnet broadcast");
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, Ipv4Addr::BROADCAST, 40_003, 137);
    assert_eq!(run(&mut fw, 3, GUEST, &mut f), Verdict::Drop(DropReason::Input), "broadcast");
    let mut f = udp_frame(GUEST_MAC, Ipv4Addr::UNSPECIFIED, ROUTER_GUEST, 40_004, 161);
    assert_eq!(run(&mut fw, 3, GUEST, &mut f), Verdict::Drop(DropReason::Input), "from 0.0.0.0");
    assert_eq!(fw.stats.rejected, 3);
    // Allowed services still pass.
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 40_005, 53);
    assert_eq!(run(&mut fw, 4, GUEST, &mut f), Verdict::Local);
    // Negative control: input drop is silent.
    let mut fw = router();
    rejecting(&mut fw, Action::Reject, false);
    let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 40_000, 22, TCP_SYN, 9, 0, b"");
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(DropReason::Input));
}

#[test]
fn rejects_share_the_icmp_rate_limit() {
    let mut fw = router();
    rejecting(&mut fw, Action::Reject, false);
    let answered = (0..100u16)
        .filter(|&i| {
            let mut f = tcp_seq_frame(GUEST_MAC, GUEST_HOST, SERVER, 30_000 + i, 80, TCP_SYN, 1, 0, b"");
            matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { .. })
        })
        .count();
    assert_eq!(answered as u64, ICMP_BURST, "a burst, then silent drops");
    assert_eq!(fw.stats.drops[DropReason::Firewall.index()], 100 - ICMP_BURST);
}

// ---- recheck: a new policy also applies to tracked connections ----

/// The guest policy of [`zoned`] with `forward` masks and `rules`.
fn zone_policy(forward: Vec<u32>, rules: Vec<Rule>) -> Option<Policy> {
    Some(Policy { forward, input: vec![None, None, Some(svc::DHCP | svc::DNS)], rules, ..Policy::default() })
}

#[test]
fn recheck_removes_connections_the_new_zones_refuse() {
    let mut fw = router();
    zoned(&mut fw);
    let mut f = tcp_frame(LAN_MAC, HOST, GUEST_HOST, 6000, 80, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: GUEST, .. }), "LAN → guest");
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 7000, 53);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: WAN, .. }), "guest → WAN");
    let port = syn_out(&mut fw);
    assert_eq!(fw.ct.len(), 3);
    // Negative control: the same policy again keeps everything.
    fw.set_policy(zone_policy(vec![0, 0b101, 0b001], vec![]));
    assert_eq!(fw.recheck(), 0);
    // LAN only to the WAN, guest nowhere.
    fw.set_policy(zone_policy(vec![0, 0b001, 0], vec![]));
    assert_eq!(fw.recheck(), 2);
    assert_eq!((fw.ct.len(), fw.stats.revoked), (1, 2));
    // The guest's next packets are new flows, refused.
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 7000, 53);
    assert_eq!(run(&mut fw, 1, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    let mut f = tcp_frame(GUEST_MAC, GUEST_HOST, HOST, 80, 6000, TCP_SYN | TCP_ACK);
    assert_eq!(run(&mut fw, 1, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
    // LAN → WAN still runs.
    let seg = tcp_segment(SERVER, ROUTER_WAN, 80, port, TCP_SYN | TCP_ACK, b"");
    let mut f = to(WAN_MAC, ipv4_frame(SERVER, ROUTER_WAN, PROTO_TCP, 50, &seg));
    assert!(matches!(run(&mut fw, 1, WAN, &mut f), Verdict::Forward { egress: LAN, .. }));
    // A network moved into a zone that may not reach the WAN.
    fw.set_zone(LAN, 2);
    assert_eq!(fw.recheck(), 1);
    assert!(fw.ct.is_empty());
}

#[test]
fn recheck_applies_rules_without_counting_them() {
    let mut fw = router();
    zoned(&mut fw);
    syn_out(&mut fw); // LAN → SERVER:80
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 7001, 53);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    let no_web = Rule {
        from: Some(1),
        to: RuleTo::Zone(0),
        protos: proto::TCP,
        src: None,
        dst: None,
        dport: Some((80, 80)),
        action: Action::Drop,
        v6: Rule6::default(),
    };
    fw.set_policy(zone_policy(vec![0, 0b101, 0b001], vec![no_web]));
    assert_eq!(fw.recheck(), 1, "TCP 80 only");
    assert_eq!(fw.rule_hits, [0], "a recheck is no hit");
    // An accept rule keeps what the zones would refuse.
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, NAS, 7002, 161);
    fw.set_policy(zone_policy(vec![0, 0b101, 0b011], vec![]));
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, .. }));
    let snmp = Rule { from: Some(2), to: RuleTo::Zone(1), protos: proto::UDP, src: None, dst: Some((NAS, 32)), dport: Some((161, 161)), action: Action::Accept, v6: Rule6::default() };
    fw.set_policy(zone_policy(vec![0, 0b101, 0b001], vec![snmp]));
    assert_eq!(fw.recheck(), 0);
    fw.set_policy(zone_policy(vec![0, 0b101, 0b001], vec![]));
    assert_eq!(fw.recheck(), 1, "without the rule");
}

#[test]
fn recheck_follows_port_forwards_and_redirects() {
    let mut fw = router();
    let web = fwd(8443, 8443, Some(443), None, true);
    with_forwards(&mut fw, vec![web]);
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5555, 8443, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, WAN, &mut f), Verdict::Forward { egress: LAN, .. }));
    let mut f = tcp_frame(LAN_MAC, HOST, ROUTER_WAN, 40_001, 8443, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: LAN, .. }), "hairpin");
    with_forwards(&mut fw, vec![web]);
    assert_eq!(fw.recheck(), 0, "the same forward keeps both");
    with_forwards(&mut fw, vec![PortForward { hairpin: false, ..web }]);
    assert_eq!(fw.recheck(), 1, "hairpin off: the internal client's");
    with_forwards(&mut fw, vec![PortForward { to: HOST, ..web }]);
    assert_eq!(fw.recheck(), 1, "another target");
    assert!(fw.ct.is_empty());
    // Forward removed.
    with_forwards(&mut fw, vec![web]);
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5556, 8443, TCP_SYN);
    assert!(matches!(run(&mut fw, 1, WAN, &mut f), Verdict::Forward { .. }));
    with_forwards(&mut fw, vec![]);
    assert_eq!(fw.recheck(), 1);
    // A masquerade whose NAT port is forwarded now (preserved port 20005).
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 20_005, 80, TCP_SYN);
    let Verdict::Forward { len, .. } = run(&mut fw, 2, LAN, &mut f) else { panic!() };
    assert_eq!(ports(&f[..len]).1, 20_005);
    with_forwards(&mut fw, vec![fwd(20_000, 20_010, None, None, false)]);
    assert_eq!(fw.recheck(), 1, "masquerade on a forwarded port");

    // The forward's own target going out from its forwarded port (WAN
    // :8443, Conntrack::create_from) keeps it across a new policy (a
    // rule toggled elsewhere), until the forward points elsewhere.
    let mut fw = router();
    let web = PortForward { protos: proto::TCP | proto::UDP, ..web };
    with_forwards(&mut fw, vec![web]);
    let mut f = udp_frame(LAN_MAC, NAS, SERVER, 443, 6881);
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!(ports(&f[..len]).1, 8443);
    let mut f = tcp_frame(LAN_MAC, NAS, SERVER, 443, 6882, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    with_forwards(&mut fw, vec![web]);
    assert_eq!(fw.recheck(), 0, "the target's own connections out stay");
    with_forwards(&mut fw, vec![PortForward { to: HOST, ..web }]);
    assert_eq!(fw.recheck(), 2, "the port is another target's now");

    // Redirects: one added takes NTP to the outside from now on.
    let mut fw = router();
    with_redirects(&mut fw, vec![]);
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_123, 123);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: WAN, .. }));
    with_redirects(&mut fw, vec![]);
    assert_eq!(fw.recheck(), 0);
    with_redirects(&mut fw, vec![ntp_to(NAS, None)]);
    assert_eq!(fw.recheck(), 1, "a redirect takes it now");
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_123, 123);
    let Verdict::Forward { next_hop, .. } = run(&mut fw, 1, GUEST, &mut f) else { panic!() };
    assert_eq!(next_hop, NAS, "the next packet is redirected");
    with_redirects(&mut fw, vec![ntp_to(NAS, None)]);
    assert_eq!(fw.recheck(), 0);
    with_redirects(&mut fw, vec![ntp_to(NAS, Some(1))]);
    assert_eq!(fw.recheck(), 1, "the redirect no longer takes guest");
}

// ---- redirects (docs/config-v2.md, [[firewall.redirect]]) ---------

fn ntp_to(to: Ipv4Addr, from: Option<u8>) -> Redirect {
    Redirect { from, protos: proto::UDP, lo: 123, hi: 123, to: RedirectTo::Host { ip: to, port: None } }
}

/// The zoned router (guest: WAN only, input DHCP + DNS) with redirects.
fn with_redirects(fw: &mut Forwarder, redirects: Vec<Redirect>) {
    zoned(fw);
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b101, 0b001],
        input: vec![None, None, Some(svc::DHCP | svc::DNS)],
        redirects,
        ..Policy::default()
    }));
}

fn udp_frame(mac: Mac, src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
    let d = udp_datagram(src, dst, sport, dport, b"ntp");
    to(mac, ipv4_frame(src, dst, PROTO_UDP, 64, &d))
}

fn taken(fw: &mut Forwarder) -> Vec<Traffic> {
    let mut out = Vec::with_capacity(8);
    fw.take_traffic(&mut out);
    out
}

/// Forward `f`; the IP packet's length.
fn pass(fw: &mut Forwarder, ifx: IfIndex, f: &[u8]) -> u64 {
    let v = run(fw, 0, ifx, &mut f.to_vec());
    assert!(matches!(v, Verdict::Forward { .. } | Verdict::Forward6 { .. }), "{v:?}");
    // Not the frame's: it is padded.
    let field = |i: usize| u64::from(u16::from_be_bytes([f[ETH_HDR + i], f[ETH_HDR + i + 1]]));
    if f[ETH_HDR] >> 4 == 4 { field(2) } else { 40 + field(4) }
}

#[test]
fn traffic_through_nat_is_counted_once_per_device() {
    let mut fw = router();
    let host = Ipv4Addr::new(192, 168, 1, 50);
    let out = udp_frame(LAN_MAC, host, SERVER, 40_000, 443);
    let back = udp_frame(WAN_MAC, SERVER, ROUTER_WAN, 443, 40_000);
    let up = pass(&mut fw, LAN, &out);
    let down = pass(&mut fw, WAN, &back) + pass(&mut fw, WAN, &back);
    let want = Traffic { inside: host.into(), down, up };
    assert_eq!(taken(&mut fw), [want]);
    assert!(taken(&mut fw).is_empty(), "nothing new");
    pass(&mut fw, WAN, &back);
    assert_eq!(taken(&mut fw), [Traffic { down: down / 2, up: 0, ..want }]);
    // No room: it waits, nothing is lost or allocated.
    pass(&mut fw, WAN, &back);
    let mut none = Vec::new();
    fw.take_traffic(&mut none);
    assert_eq!(none.capacity(), 0);
    pass(&mut fw, WAN, &back);
    assert_eq!(taken(&mut fw), [Traffic { down, up: 0, ..want }]);
    // Switched on later: what was before is skipped.
    pass(&mut fw, WAN, &back);
    fw.skip_traffic();
    assert!(taken(&mut fw).is_empty());
}

#[test]
fn traffic_of_a_port_forward_and_over_ipv6() {
    // Opened from outside: the device is the NAS, what it sends is upload.
    let mut fw = router();
    with_forwards(&mut fw, vec![PortForward { protos: proto::UDP, ..fwd(27_015, 27_015, None, None, false) }]);
    let down = pass(&mut fw, WAN, &udp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5000, 27_015));
    let reply = udp_frame(LAN_MAC, NAS, SERVER, 27_015, 5000);
    let up = pass(&mut fw, LAN, &reply) + pass(&mut fw, LAN, &reply);
    let want = Traffic { inside: NAS.into(), down, up };
    assert_eq!(taken(&mut fw), [want]);

    let mut fw = router6f();
    let up = pass(&mut fw, LAN, &frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 40_000, 443, b"input")));
    let down = pass(&mut fw, WAN, &frame6(WAN_MAC, S6, H6, 64, PROTO_UDP, &udp6(S6, H6, 443, 40_000, b"some state")));
    let want = Traffic { inside: a6(H6).into(), down, up };
    assert_eq!(taken(&mut fw), [want]);
}

#[test]
fn igmp_queries_reach_the_router_from_networks_only() {
    let mut fw = router();
    // No service allowed to the router, from the WAN or the LAN.
    fw.set_policy(Some(Policy { input: vec![Some(0), Some(0)], ..Policy::default() }));
    let mut q = alloc::vec![0x11, 100, 0, 0, 0, 0, 0, 0];
    let c = crate::wire::checksum(&q);
    crate::wire::put16(&mut q, 2, c);
    let all = Ipv4Addr::new(224, 0, 0, 1);
    let mut f = to(crate::local::multicast_mac4(all), ipv4_frame(HOST, all, PROTO_IGMP, 1, &q));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local, "a query on the LAN");
    let mut f = to(crate::local::multicast_mac4(all), ipv4_frame(SERVER, all, PROTO_IGMP, 1, &q));
    assert_ne!(run(&mut fw, 0, WAN, &mut f), Verdict::Local, "not from the WAN");
    // A report from a host is no query: refused as before.
    q[0] = 0x16;
    let mut f = to(crate::local::multicast_mac4(all), ipv4_frame(HOST, all, PROTO_IGMP, 1, &q));
    assert_ne!(run(&mut fw, 0, LAN, &mut f), Verdict::Local);
}

#[test]
fn redirect_from_another_network_both_ways() {
    let mut fw = router();
    with_redirects(&mut fw, vec![ntp_to(NAS, None)]);
    // Guest → an NTP server on the internet: to the NAS on the LAN,
    // although guest may not reach the LAN; the source stays.
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_123, 123);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, GUEST, &mut f) else {
        panic!("not redirected")
    };
    assert_eq!((egress, next_hop), (LAN, NAS));
    assert_eq!(ports(&f[..len]), (GUEST_HOST, 40_123, NAS, 123));
    assert!(checksums_ok(&f[..len]));
    let mut r = udp_frame(LAN_MAC, NAS, GUEST_HOST, 123, 40_123);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 1, LAN, &mut r) else {
        panic!("reply not forwarded")
    };
    assert_eq!((egress, next_hop), (GUEST, GUEST_HOST));
    assert_eq!(ports(&r[..len]), (SERVER, 123, GUEST_HOST, 40_123), "looks like the server answered");
    assert!(checksums_ok(&r[..len]));
    assert_eq!(fw.redirect_hits, [1]);
    // Control: the NAS itself on another port stays out of reach.
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, NAS, 40_124, 124);
    assert_eq!(run(&mut fw, 2, GUEST, &mut f), Verdict::Drop(DropReason::Firewall));
}

#[test]
fn redirect_on_the_targets_network_answers_through_the_router() {
    let mut fw = router();
    with_redirects(&mut fw, vec![ntp_to(NAS, None)]);
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_123, 123);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!("not redirected")
    };
    assert_eq!((egress, next_hop), (LAN, NAS), "back out of the LAN");
    let (src, sport, dst, dport) = ports(&f[..len]);
    assert_eq!((src, dst, dport), (ROUTER_LAN, NAS, 123), "from the router, else the NAS answers directly");
    assert!(checksums_ok(&f[..len]));
    let mut r = udp_frame(LAN_MAC, NAS, ROUTER_LAN, 123, sport);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 1, LAN, &mut r) else {
        panic!("reply not forwarded")
    };
    assert_eq!((egress, next_hop), (LAN, HOST));
    assert_eq!(ports(&r[..len]), (SERVER, 123, HOST, 40_123));
    assert!(checksums_ok(&r[..len]));
    // To the router's address: it serves no NTP, so redirected too.
    let mut f = udp_frame(LAN_MAC, HOST, ROUTER_LAN, 40_125, 123);
    let Verdict::Forward { next_hop, len, .. } = run(&mut fw, 2, LAN, &mut f) else {
        panic!("router address not redirected")
    };
    assert_eq!((next_hop, ports(&f[..len]).2), (NAS, NAS));
    assert_eq!(fw.redirect_hits, [2]);
}

#[test]
fn redirect_leaves_other_traffic_alone() {
    let mut fw = router();
    with_redirects(&mut fw, vec![ntp_to(NAS, None)]);
    // The target's own queries go out to the internet.
    let mut f = udp_frame(LAN_MAC, NAS, SERVER, 40_123, 123);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!("target's query not to the WAN")
    };
    assert_eq!(ports(&f[..len]).2, SERVER);
    // Inside another network: as addressed.
    let mut f = udp_frame(LAN_MAC, HOST, GUEST_HOST, 40_124, 123);
    let Verdict::Forward { egress: GUEST, len, .. } = run(&mut fw, 0, LAN, &mut f) else {
        panic!("LAN → guest host not forwarded")
    };
    assert_eq!(ports(&f[..len]).2, GUEST_HOST);
    // Other ports and protocols.
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_125, 124);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 40_126, 123, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    // Broadcast and the router's own services stay local.
    let mut f = udp_frame(LAN_MAC, HOST, Ipv4Addr::BROADCAST, 40_127, 123);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local);
    let all = Redirect { protos: proto::TCP | proto::UDP, lo: 1, hi: 1000, ..ntp_to(NAS, None) };
    with_redirects(&mut fw, vec![all]);
    for (p, port) in [(PROTO_UDP, 53), (PROTO_UDP, 67), (PROTO_TCP, 80), (PROTO_TCP, 53)] {
        let mut f = match p {
            PROTO_UDP => udp_frame(LAN_MAC, HOST, ROUTER_LAN, 40_128, port),
            _ => tcp_frame(LAN_MAC, HOST, ROUTER_LAN, 40_128, port, TCP_SYN),
        };
        assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local, "router's {p}/{port}");
    }
    // …but to the internet the same ports are redirected.
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_129, 53);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: LAN, next_hop: NAS, .. }));
    assert_eq!(fw.redirect_hits, [1]);
}

fn ntp_to_router(from: Option<u8>) -> Redirect {
    Redirect { from, protos: proto::UDP, lo: 123, hi: 123, to: RedirectTo::Router }
}

#[test]
fn redirect_to_the_router_hands_the_packet_over_as_addressed() {
    let mut fw = router();
    // Control: without the redirect, NTP to the internet goes out.
    with_redirects(&mut fw, vec![]);
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_120, 123);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    let tracked = fw.ct.len();
    with_redirects(&mut fw, vec![ntp_to_router(None)]);
    // From the LAN and from the guest (whose zone may not send NTP to
    // the router: the redirect lets it in), each packet, unchanged.
    for (n, (iface, mac, host)) in [(LAN, LAN_MAC, HOST), (GUEST, GUEST_MAC, GUEST_HOST)].into_iter().enumerate() {
        for sport in [40_121, 40_122] {
            let mut f = udp_frame(mac, host, SERVER, sport, 123);
            let before = f.clone();
            assert_eq!(run(&mut fw, n as u64, iface, &mut f), Verdict::Local, "from {host}");
            assert_eq!(f, before, "still addressed to the server");
        }
    }
    assert_eq!(fw.redirect_hits, [4], "every packet counts");
    assert_eq!(fw.ct.len(), tracked, "untracked: no new connection");
}

#[test]
fn redirect_to_the_router_leaves_other_traffic_alone() {
    let mut fw = router();
    with_redirects(&mut fw, vec![ntp_to_router(None)]);
    // To the router's own address: its input, as the zones say (the
    // guest may only use DHCP and DNS there).
    let mut f = udp_frame(LAN_MAC, HOST, ROUTER_LAN, 40_123, 123);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Local);
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, ROUTER_GUEST, 40_123, 123);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(_)), "the guest zone's input");
    // Inside another network, other ports, TCP: as addressed.
    let mut f = udp_frame(LAN_MAC, HOST, GUEST_HOST, 40_124, 123);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: GUEST, .. }));
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_125, 124);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    let mut f = tcp_frame(LAN_MAC, HOST, SERVER, 40_126, 123, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    // From the WAN: never.
    let mut f = udp_frame(WAN_MAC, SERVER, Ipv4Addr::new(203, 0, 113, 9), 40_127, 123);
    assert_ne!(run(&mut fw, 0, WAN, &mut f), Verdict::Local);
    assert_eq!(fw.redirect_hits, [0]);
    // Only from its zone.
    with_redirects(&mut fw, vec![ntp_to_router(Some(2))]);
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_128, 123);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }), "LAN zone: out");
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_128, 123);
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), Verdict::Local, "guest zone: the router");
}

#[test]
fn redirect_to_the_router_ends_tracked_connections() {
    let mut fw = router();
    with_redirects(&mut fw, vec![]);
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_130, 123);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
    assert_eq!(fw.recheck(), 0, "control: nothing changed");
    with_redirects(&mut fw, vec![ntp_to_router(None)]);
    assert_eq!(fw.recheck(), 1, "the redirect takes it now");
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_130, 123);
    assert_eq!(run(&mut fw, 1, LAN, &mut f), Verdict::Local, "its next packet goes to the router");
}

#[test]
fn redirect_only_from_its_zone() {
    let mut fw = router();
    with_redirects(&mut fw, vec![ntp_to(NAS, Some(2))]);
    let mut f = udp_frame(LAN_MAC, HOST, SERVER, 40_123, 123);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { egress: WAN, .. }), "LAN zone: as addressed");
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_123, 123);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: LAN, next_hop: NAS, .. }));
    // Control: without redirects guest NTP goes to the internet.
    with_redirects(&mut fw, vec![]);
    let mut f = udp_frame(GUEST_MAC, GUEST_HOST, SERVER, 40_124, 123);
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward { egress: WAN, .. }));
}

#[test]
fn redirected_connections_keep_one_shard() {
    // Target on the guest network; the LAN zone may reach it directly.
    let target = Ipv4Addr::new(10, 20, 0, 10);
    let internal = [(ROUTER_LAN, 24), (ROUTER_GUEST, 24)];
    for from in [None, Some(2)] {
        let redirects = [ntp_to(target, from)];
        let hints = ShardHints { internal: &internal, routed: &[], wan: Some(ROUTER_WAN), forwards: &[], redirects: &redirects, hashed_ports: false };
        let mut fws = shards();
        for fw in &mut fws {
            with_redirects(fw, redirects.to_vec());
        }
        let shard = |role, f: &[u8]| shard_of(role, &f[..f.len() - 64], SHARDS, 42, &hints);
        for i in 0..32u16 {
            let host = Ipv4Addr::new(192, 168, 1, 100 + i as u8);
            let sport = 41_000 + i;
            // LAN host → the internet's NTP: redirected (from = any) to
            // the guest target without SNAT, or (from = guest) NATed
            // out to the WAN.
            let mut f = udp_frame(LAN_MAC, host, SERVER, sport, 123);
            let k = shard(Role::Lan, &f);
            let len = f.len() - 64;
            match (from, fws[k].process(0, LAN, &mut f, len)) {
                (None, Verdict::Forward { egress: GUEST, .. }) => {
                    let mut r = udp_frame(GUEST_MAC, target, host, 123, sport);
                    assert_eq!(shard(Role::Lan, &r), k, "redirect reply {i}");
                    let len = r.len() - 64;
                    assert!(matches!(fws[k].process(1, GUEST, &mut r, len), Verdict::Forward { egress: LAN, .. }));
                    // The target's ICMP error about the query.
                    let q = udp_frame(GUEST_MAC, host, target, sport, 123);
                    let mut icmp = vec![wire::ICMP_DEST_UNREACH, 3, 0, 0, 0, 0, 0, 0];
                    icmp.extend_from_slice(&q[ETH_HDR..ETH_HDR + 28]);
                    let c = wire::checksum(&icmp);
                    icmp[2..4].copy_from_slice(&c.to_be_bytes());
                    let mut e = to(GUEST_MAC, ipv4_frame(target, host, PROTO_ICMP, 64, &icmp));
                    assert_eq!(shard(Role::Lan, &e), k, "ICMP error {i}");
                    let len = e.len() - 64;
                    assert!(matches!(fws[k].process(2, GUEST, &mut e, len), Verdict::Forward { egress: LAN, .. }));
                }
                (Some(_), Verdict::Forward { egress: WAN, len, .. }) => {
                    let natport = ports(&f[..len]).1;
                    let mut r = udp_frame(WAN_MAC, SERVER, ROUTER_WAN, 123, natport);
                    assert_eq!(shard(Role::Wan, &r), k, "NAT reply {i}");
                    let len = r.len() - 64;
                    assert!(matches!(fws[k].process(1, WAN, &mut r, len), Verdict::Forward { egress: LAN, .. }));
                }
                (_, v) => panic!("{from:?} flow {i}: {v:?}"),
            }
            // LAN host → the target directly (the zones allow it).
            let mut f = udp_frame(LAN_MAC, host, target, sport + 100, 123);
            let k = shard(Role::Lan, &f);
            let len = f.len() - 64;
            assert!(matches!(fws[k].process(3, LAN, &mut f, len), Verdict::Forward { egress: GUEST, .. }));
            let mut r = udp_frame(GUEST_MAC, target, host, 123, sport + 100);
            assert_eq!(shard(Role::Lan, &r), k, "direct reply {i}");
            let len = r.len() - 64;
            assert!(matches!(fws[k].process(3, GUEST, &mut r, len), Verdict::Forward { egress: LAN, .. }));
            // Guest host on the target's network: through the router.
            let ghost = Ipv4Addr::new(10, 20, 0, 100 + i as u8);
            let mut f = udp_frame(GUEST_MAC, ghost, SERVER, sport, 123);
            let k = shard(Role::Lan, &f);
            let len = f.len() - 64;
            let Verdict::Forward { egress: GUEST, len, .. } = fws[k].process(4, GUEST, &mut f, len) else {
                panic!("guest {i} not redirected")
            };
            let natport = ports(&f[..len]).1;
            let mut r = udp_frame(GUEST_MAC, target, ROUTER_GUEST, 123, natport);
            assert_eq!(shard(Role::Lan, &r), k, "SNAT reply {i}");
            let len = r.len() - 64;
            assert!(matches!(fws[k].process(5, GUEST, &mut r, len), Verdict::Forward { egress: GUEST, .. }));
        }
    }
}

// ---- fragments (crate::frag) ----------------------------------------

/// `l4` as IPv4 fragments of at most `chunk` L4 bytes (a multiple of
/// 8), IP ID `id`, as frames to `mac`.
fn fragments(mac: Mac, src: Ipv4Addr, dst: Ipv4Addr, proto: u8, id: u16, l4: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    l4.chunks(chunk)
        .enumerate()
        .map(|(i, c)| {
            let mut f = ipv4_frame(src, dst, proto, 64, c);
            let more = (i + 1) * chunk < l4.len();
            wire::put16(&mut f, ETH_HDR + 4, id);
            wire::put16(&mut f, ETH_HDR + 6, (i * chunk / 8) as u16 | if more { 0x2000 } else { 0 });
            wire::put16(&mut f, ETH_HDR + 10, 0);
            let c = wire::checksum(&f[ETH_HDR..ETH_HDR + 20]);
            wire::put16(&mut f, ETH_HDR + 10, c);
            to(mac, f)
        })
        .collect()
}

/// The datagram the forwarded fragments make up again: (source,
/// destination, L4 bytes), checking each IP header.
fn reassemble(out: &[(Vec<u8>, usize)]) -> (Ipv4Addr, Ipv4Addr, Vec<u8>) {
    let mut l4 = Vec::new();
    let (f0, l0) = &out[0];
    let first = view(&f0[..*l0]);
    for (f, len) in out {
        let f = &f[..*len];
        let v = view(f);
        assert_eq!(wire::checksum(&f[ETH_HDR..ETH_HDR + 20]), 0, "IP header checksum");
        assert_eq!((v.src(f), v.dst(f), v.id(f)), (first.src(&f0[..*l0]), first.dst(&f0[..*l0]), first.id(&f0[..*l0])));
        assert_eq!(v.frag_offset as usize * 8, l4.len(), "in order, no gaps");
        assert_eq!(v.ttl(f), 63);
        l4.extend_from_slice(&f[v.l4..v.l4 + v.l4_len]);
    }
    (first.src(&f0[..*l0]), first.dst(&f0[..*l0]), l4)
}

/// Forward a datagram's fragments in the given order the way the
/// datapath does: the first through `process`, the others with its
/// decision (held until it is known).
fn forward_frags(fw: &mut Forwarder, ifx: IfIndex, frames: Vec<Vec<u8>>, order: &[usize]) -> Vec<(Vec<u8>, usize)> {
    let mut decision = None;
    let mut held = Vec::new();
    let mut out = Vec::new();
    for &i in order {
        let mut f = frames[i].clone();
        let len = f.len() - 64;
        if i == 0 {
            let Verdict::Forward { len, .. } = fw.process(0, ifx, &mut f, len) else { panic!("first fragment not forwarded") };
            decision = fw.take_fragment();
            assert!(decision.is_some());
            out.push((i, f, len));
            for (j, mut h) in core::mem::take(&mut held) {
                let hl = Vec::len(&h) - 64;
                let Verdict::Forward { len, .. } = fw.forward_fragment(0, ifx, &mut h, hl, decision.as_ref().unwrap()) else { panic!() };
                out.push((j, h, len));
            }
        } else if let Some(d) = &decision {
            let Verdict::Forward { len, egress, .. } = fw.forward_fragment(0, ifx, &mut f, len, d) else { panic!() };
            let frag::Decision::V4(d4) = d else { panic!("IPv4 decision") };
            assert_eq!(egress, d4.egress);
            out.push((i, f, len));
        } else {
            held.push((i, f));
        }
    }
    out.sort_by_key(|(i, _, _)| *i);
    out.into_iter().map(|(_, f, l)| (f, l)).collect()
}

#[test]
fn fragmented_udp_through_nat_both_ways() {
    let mut fw = router();
    let payload: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
    let dgram = udp_datagram(HOST, SERVER, 5000, 4500, &payload);
    let frames = fragments(LAN_MAC, HOST, SERVER, PROTO_UDP, 0x4242, &dgram, 1480);
    assert_eq!(frames.len(), 3);
    let out = forward_frags(&mut fw, LAN, frames, &[0, 1, 2]);
    let (src, dst, l4) = reassemble(&out);
    assert_eq!((src, dst), (ROUTER_WAN, SERVER));
    assert_eq!(wire::l4_checksum(src, dst, PROTO_UDP, &l4), 0, "UDP checksum of the whole datagram");
    assert_eq!(&l4[8..], &payload[..]);
    let nat_port = wire::get16(&l4, 0);
    assert_eq!(wire::get16(&l4, 2), 4500);
    // The answer, fragmented, back to the NAT port; the second fragment
    // first (held until the first arrives).
    let reply = udp_datagram(SERVER, ROUTER_WAN, 4500, nat_port, &payload);
    let frames = fragments(WAN_MAC, SERVER, ROUTER_WAN, PROTO_UDP, 0x0777, &reply, 1480);
    let out = forward_frags(&mut fw, WAN, frames, &[1, 0, 2]);
    let (src, dst, l4) = reassemble(&out);
    assert_eq!((src, dst), (SERVER, HOST));
    assert_eq!(wire::get16(&l4, 2), 5000, "back to the host's port");
    assert_eq!(wire::l4_checksum(src, dst, PROTO_UDP, &l4), 0);
    assert_eq!(&l4[8..], &payload[..]);
}

#[test]
fn fragmented_ping_through_nat() {
    let mut fw = router();
    let mut echo = icmp_echo(ICMP_ECHO_REQUEST, 0x77, 1);
    echo.extend((0..2000u32).map(|i| i as u8));
    wire::put16(&mut echo, 2, 0);
    let c = wire::checksum(&echo);
    wire::put16(&mut echo, 2, c);
    let frames = fragments(LAN_MAC, HOST, SERVER, PROTO_ICMP, 9, &echo, 1480);
    let out = forward_frags(&mut fw, LAN, frames, &[0, 1]);
    let (src, _, l4) = reassemble(&out);
    assert_eq!(src, ROUTER_WAN);
    assert_eq!(wire::checksum(&l4), 0, "ICMP checksum after the identifier rewrite");
}

#[test]
fn fragment_refusals() {
    let mut fw = router();
    let dgram = udp_datagram(HOST, SERVER, 5000, 4500, &[1u8; 3000]);
    let frames = fragments(LAN_MAC, HOST, SERVER, PROTO_UDP, 1, &dgram, 1480);
    // A later fragment without its first one.
    let mut f = frames[1].clone();
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Fragment));
    let mut f = frames[0].clone();
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }));
    let d = fw.take_fragment().unwrap();
    assert_eq!(fw.take_fragment(), None, "taken once");
    // TTL 1, too large for the egress: dropped, no ICMP error.
    let mut f = frames[1].clone();
    f[ETH_HDR + 8] = 1;
    wire::put16(&mut f, ETH_HDR + 10, 0);
    let c = wire::checksum(&f[ETH_HDR..ETH_HDR + 20]);
    wire::put16(&mut f, ETH_HDR + 10, c);
    let len = f.len() - 64;
    assert_eq!(fw.forward_fragment(0, LAN, &mut f, len, &d), Verdict::Drop(DropReason::Fragment));
    // Larger than the egress: split (a fragment is split again).
    fw.set_mtu(WAN, 1000);
    let mut f = frames[1].clone();
    assert!(matches!(fw.forward_fragment(0, LAN, &mut f, len, &d), Verdict::Forward { split: 1000, .. }));
    fw.split = false;
    let mut f = frames[1].clone();
    assert_eq!(fw.forward_fragment(0, LAN, &mut f, len, &d), Verdict::Drop(DropReason::TooBig));
    fw.split = true;
    fw.set_mtu(WAN, 1500);
    // The connection gone: its fragments go nowhere.
    let frag::Decision::V4(d4) = d else { panic!("IPv4 decision") };
    fw.ct.remove(d4.conn);
    let mut f = frames[1].clone();
    assert_eq!(fw.forward_fragment(0, LAN, &mut f, len, &d), Verdict::Drop(DropReason::Fragment));
    // Tiny first fragment (no room for the ports): refused.
    let tiny = fragments(LAN_MAC, HOST, SERVER, PROTO_UDP, 2, &dgram, 8);
    let mut f = tiny[0].clone();
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward { .. }), "8 bytes hold the UDP header");
    let tcp = tcp_segment(HOST, SERVER, 40001, 80, TCP_SYN, &[0u8; 64]);
    let tiny = fragments(LAN_MAC, HOST, SERVER, PROTO_TCP, 3, &tcp, 16);
    let mut f = tiny[0].clone();
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Fragment), "no room for the TCP flags");
    assert_eq!(fw.take_fragment(), None);
    // Tracking off (negative control): first fragments dropped too.
    fw.fragments = false;
    let mut f = frames[0].clone();
    assert_eq!(run(&mut fw, 0, LAN, &mut f), Verdict::Drop(DropReason::Fragment));
    assert_eq!(fw.take_fragment(), None);
    // A first fragment refused by the firewall leaves no decision.
    fw.fragments = true;
    let inbound = udp_datagram(SERVER, HOST, 4500, 5000, &[1u8; 3000]);
    let frames = fragments(WAN_MAC, SERVER, HOST, PROTO_UDP, 4, &inbound, 1480);
    let mut f = frames[0].clone();
    assert!(matches!(run(&mut fw, 0, WAN, &mut f), Verdict::Drop(_)));
    assert_eq!(fw.take_fragment(), None);
}

// ---- IPv6 to the router (docs/ipv6.md step 1) ------------------------

const ULA_LAN: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x1, 0x2, 0, 0, 0, 0, 1);
const ULA_GUEST: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x1, 0x2, 1, 0, 0, 0, 1);
const V6_HOST: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x1, 0x2, 0, 0, 0, 0, 0x100);
const HOST_MAC: Mac = [2, 0, 0, 0, 0, 9];

/// Ethernet + IPv6 to `dmac`, `ext` = extension headers (their first
/// byte is patched with the next one), then `proto` and `payload`.
fn ipv6_frame(dmac: Mac, src: Ipv6Addr, dst: Ipv6Addr, hop: u8, ext: &[(u8, Vec<u8>)], proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, (_, h)) in ext.iter().enumerate() {
        let mut h = h.clone();
        h[0] = ext.get(i + 1).map_or(proto, |e| e.0);
        body.extend_from_slice(&h);
    }
    body.extend_from_slice(payload);
    let mut f = Vec::new();
    f.extend_from_slice(&dmac);
    f.extend_from_slice(&HOST_MAC);
    f.extend_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(body.len() as u16).to_be_bytes());
    f.push(ext.first().map_or(proto, |e| e.0));
    f.push(hop);
    f.extend_from_slice(&src.octets());
    f.extend_from_slice(&dst.octets());
    f.extend_from_slice(&body);
    f.resize(f.len() + 64, 0); // tailroom, as `run` expects
    f
}

fn l4(sport: u16, dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0..2].copy_from_slice(&sport.to_be_bytes());
    p[2..4].copy_from_slice(&dport.to_be_bytes());
    p
}

fn icmp6(t: u8) -> Vec<u8> {
    vec![t, 0, 0, 0, 0, 0, 0, 0]
}

/// `router()` + the guest zone, IPv6 on, ULAs on LAN and guest.
fn router6() -> Forwarder {
    let mut fw = router();
    zoned(&mut fw);
    fw.policy.as_mut().unwrap().input[0] = Some(0); // the WAN: silent
    fw.ipv6 = true;
    fw.set_ula6(LAN, Some(ULA_LAN));
    fw.set_ula6(GUEST, Some(ULA_GUEST));
    fw
}

fn v6(fw: &mut Forwarder, ifx: IfIndex, mut f: Vec<u8>) -> Verdict {
    run(fw, 0, ifx, &mut f)
}

const LOCAL: Verdict = Verdict::Local;
const fn dropped(r: DropReason) -> Verdict {
    Verdict::Drop(r)
}

#[test]
fn ipv6_link_local_override_on_the_wan() {
    // PPPoE: the WAN's link-local address comes from IPv6CP.
    let mut fw = router6();
    let ipv6cp = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x1234, 0, 0, 1);
    let gw = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let reply = |dst| ipv6_frame(WAN_MAC, gw, dst, 64, &[], PROTO_UDP, &l4(547, 546));
    assert_eq!(v6(&mut fw, WAN, reply(wire::link_local(WAN_MAC))), LOCAL);
    assert_ne!(v6(&mut fw, WAN, reply(ipv6cp)), LOCAL);
    fw.set_ll6(WAN, Some(ipv6cp));
    assert_eq!(v6(&mut fw, WAN, reply(ipv6cp)), LOCAL);
    assert_ne!(v6(&mut fw, WAN, reply(wire::link_local(WAN_MAC))), LOCAL);
    fw.set_ll6(WAN, None);
    assert_eq!(v6(&mut fw, WAN, reply(wire::link_local(WAN_MAC))), LOCAL);
}

#[test]
fn ipv6_off_drops_everything() {
    let mut fw = router6();
    fw.ipv6 = false;
    let f = ipv6_frame(LAN_MAC, V6_HOST, ULA_LAN, 64, &[], PROTO_UDP, &l4(1000, 53));
    assert_eq!(v6(&mut fw, LAN, f), dropped(DropReason::Unsupported));
}

#[test]
fn ipv6_zone_input_applies_to_the_router_addresses() {
    let mut fw = router6();
    let ll = wire::link_local(GUEST_MAC);
    // LAN (input: everything): DNS and the web interface on the ULA and
    // on the link-local address.
    for dst in [ULA_LAN, wire::link_local(LAN_MAC)] {
        for (p, port) in [(PROTO_UDP, 53), (PROTO_TCP, 80)] {
            let f = ipv6_frame(LAN_MAC, V6_HOST, dst, 64, &[], p, &l4(40000, port));
            assert_eq!(v6(&mut fw, LAN, f), LOCAL, "{dst} {port}");
        }
    }
    // Guest (DHCP + DNS only): DNS passes, the web interface and ping
    // do not.
    for dst in [ULA_GUEST, ll] {
        let f = ipv6_frame(GUEST_MAC, V6_HOST, dst, 64, &[], PROTO_UDP, &l4(40000, 53));
        assert_eq!(v6(&mut fw, GUEST, f), LOCAL);
        let f = ipv6_frame(GUEST_MAC, V6_HOST, dst, 64, &[], PROTO_TCP, &l4(40000, 80));
        assert_eq!(v6(&mut fw, GUEST, f), dropped(DropReason::Input));
        let f = ipv6_frame(GUEST_MAC, V6_HOST, dst, 64, &[], PROTO_ICMPV6, &icmp6(wire::ICMPV6_ECHO_REQUEST));
        assert_eq!(v6(&mut fw, GUEST, f), dropped(DropReason::Input));
    }
    // The router's LAN address from the guest network is input too,
    // under the guest zone's policy (as IPv4), not forwarded onto the
    // LAN (where it was lost): DNS passes, the web interface not.
    let guest_host = Ipv6Addr::new(0xfd00, 0x1, 0x2, 1, 0, 0, 0, 0x100);
    let f = ipv6_frame(GUEST_MAC, guest_host, ULA_LAN, 64, &[], PROTO_UDP, &l4(40000, 53));
    assert_eq!(v6(&mut fw, GUEST, f), LOCAL);
    let f = ipv6_frame(GUEST_MAC, guest_host, ULA_LAN, 64, &[], PROTO_TCP, &l4(40000, 80));
    assert_eq!(v6(&mut fw, GUEST, f), dropped(DropReason::Input));
    // The WAN: silent, but neighbor discovery and replies to the
    // router's clients pass.
    let wan_ll = wire::link_local(WAN_MAC);
    let gw = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let f = ipv6_frame(WAN_MAC, gw, wan_ll, 64, &[], PROTO_TCP, &l4(40000, 80));
    assert_eq!(v6(&mut fw, WAN, f), dropped(DropReason::Input));
    let f = ipv6_frame(WAN_MAC, gw, wan_ll, 255, &[], PROTO_ICMPV6, &icmp6(136));
    assert_eq!(v6(&mut fw, WAN, f), LOCAL);
    let f = ipv6_frame(WAN_MAC, gw, wan_ll, 64, &[], PROTO_UDP, &l4(53, 61000));
    assert_eq!(v6(&mut fw, WAN, f), LOCAL);
    assert!(fw.stats.drops[DropReason::Input.index()] >= 3);
}

#[test]
fn ipv6_neighbor_discovery_and_multicast() {
    let mut fw = router6();
    let ll_host = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
    let all_routers = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    let solicited = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 1);
    let mcast = [0x33, 0x33, 0, 0, 0, 2];
    // RS and NS with hop limit 255: local; 254: invalid (off-link).
    let rs = ipv6_frame(mcast, ll_host, all_routers, 255, &[], PROTO_ICMPV6, &icmp6(133));
    assert_eq!(v6(&mut fw, GUEST, rs), LOCAL); // the guest zone too
    let rs = ipv6_frame(mcast, ll_host, all_routers, 254, &[], PROTO_ICMPV6, &icmp6(133));
    assert_eq!(v6(&mut fw, LAN, rs), dropped(DropReason::Invalid));
    let ns = ipv6_frame(mcast, ll_host, solicited, 255, &[], PROTO_ICMPV6, &icmp6(135));
    assert_eq!(v6(&mut fw, LAN, ns), LOCAL);
    // MLD reports to ff02::16: not needed; a query to all nodes: local.
    let mld = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);
    let r = ipv6_frame(mcast, ll_host, mld, 1, &[], PROTO_ICMPV6, &icmp6(143));
    assert_eq!(v6(&mut fw, LAN, r), dropped(DropReason::NotForUs));
    let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let q = ipv6_frame(mcast, ll_host, all, 1, &[], PROTO_ICMPV6, &icmp6(130));
    assert_eq!(v6(&mut fw, LAN, q), LOCAL);
    // mDNS on ff02::fb: the zone's mdns service decides (the guest has none).
    let fb = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
    let m = ipv6_frame(mcast, ll_host, fb, 255, &[], PROTO_UDP, &l4(5353, 5353));
    assert_eq!(v6(&mut fw, LAN, m.clone()), LOCAL);
    assert_eq!(v6(&mut fw, GUEST, m), dropped(DropReason::Input));
    // Other groups and other hosts' unicast: not for us.
    let other = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, 2);
    let f = ipv6_frame(mcast, ll_host, other, 1, &[], PROTO_UDP, &l4(1, 2));
    assert_eq!(v6(&mut fw, LAN, f), dropped(DropReason::NotForUs));
    let f = ipv6_frame([2, 9, 9, 9, 9, 9], ll_host, ULA_LAN, 64, &[], PROTO_UDP, &l4(1, 53));
    assert_eq!(v6(&mut fw, LAN, f), dropped(DropReason::NotForUs));
}

#[test]
fn ipv6_rules_without_addresses_apply() {
    let mut fw = router6();
    let p = fw.policy.as_mut().unwrap();
    // An IPv4-only rule (it has a source prefix) and one for any family.
    p.rules = vec![
        Rule { from: Some(2), to: RuleTo::Router, protos: proto::TCP, src: Some((GUEST_HOST, 32)), dst: None, dport: Some((80, 80)), action: Action::Accept, v6: Rule6::default() },
        Rule { from: Some(2), to: RuleTo::Router, protos: proto::ICMP, src: None, dst: None, dport: None, action: Action::Accept, v6: Rule6::default() },
    ];
    fw.set_policy(fw.policy.clone());
    let f = ipv6_frame(GUEST_MAC, V6_HOST, ULA_GUEST, 64, &[], PROTO_TCP, &l4(40000, 80));
    assert_eq!(v6(&mut fw, GUEST, f), dropped(DropReason::Input));
    let f = ipv6_frame(GUEST_MAC, V6_HOST, ULA_GUEST, 64, &[], PROTO_ICMPV6, &icmp6(wire::ICMPV6_ECHO_REQUEST));
    assert_eq!(v6(&mut fw, GUEST, f), LOCAL);
    assert_eq!(fw.rule_hits, vec![0, 1]);
}

#[test]
fn ipv6_extension_headers() {
    let mut fw = router6();
    let hbh = (0u8, vec![0u8, 0, 1, 4, 0, 0, 0, 0]); // PadN
    let dest = (60u8, vec![0u8, 0, 1, 4, 0, 0, 0, 0]);
    let rh2 = (43u8, vec![0u8, 0, 2, 0, 0, 0, 0, 0]);
    let rh0 = (43u8, vec![0u8, 0, 0, 0, 0, 0, 0, 0]);
    let frag_first = (44u8, vec![0u8, 0, 0, 1, 0, 0, 0, 7]); // offset 0, M
    let frag_later = (44u8, vec![0u8, 0, 0, 8, 0, 0, 0, 7]); // offset 1
    let web = |ext: &[(u8, Vec<u8>)]| ipv6_frame(GUEST_MAC, V6_HOST, ULA_GUEST, 64, ext, PROTO_TCP, &l4(40000, 80));
    let dns = |ext: &[(u8, Vec<u8>)]| ipv6_frame(GUEST_MAC, V6_HOST, ULA_GUEST, 64, ext, PROTO_UDP, &l4(40000, 53));
    // The walk finds the port behind the headers.
    assert_eq!(v6(&mut fw, GUEST, web(&[hbh.clone(), dest.clone(), rh2.clone()])), dropped(DropReason::Input));
    assert_eq!(v6(&mut fw, GUEST, dns(&[hbh.clone(), dest.clone(), frag_first.clone()])), LOCAL);
    // A later fragment has no port: not a service the guest may use.
    assert_eq!(v6(&mut fw, GUEST, dns(&[frag_later])), dropped(DropReason::Input));
    // Refused: routing type 0, Hop-by-Hop not first, too many headers,
    // a header running past the packet.
    assert_eq!(v6(&mut fw, GUEST, dns(&[rh0])), dropped(DropReason::Malformed));
    assert_eq!(v6(&mut fw, GUEST, dns(&[dest.clone(), hbh.clone()])), dropped(DropReason::Malformed));
    let many: Vec<_> = (0..9).map(|_| dest.clone()).collect();
    assert_eq!(v6(&mut fw, GUEST, dns(&many)), dropped(DropReason::Malformed));
    let mut f = dns(&[dest]);
    f[ETH_HDR + 40 + 1] = 200; // Hdr Ext Len far beyond the packet
    assert_eq!(v6(&mut fw, GUEST, f), dropped(DropReason::Malformed));
    // A payload length beyond the frame, or IPv4 in an IPv6 EtherType.
    let mut f = dns(&[]);
    f[ETH_HDR + 4] = 0xff;
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), dropped(DropReason::Malformed));
    let mut f = dns(&[]);
    f[ETH_HDR] = 0x45;
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), dropped(DropReason::Malformed));
}

#[test]
fn ipv6_link_local_and_solicited_node() {
    assert_eq!(
        wire::link_local([0x52, 0x54, 0, 0x12, 0x34, 0x56]),
        "fe80::5054:ff:fe12:3456".parse::<Ipv6Addr>().unwrap()
    );
    assert!(wire::is_solicited_node("ff02::1:ff12:3456".parse().unwrap()));
    assert!(!wire::is_solicited_node("ff02::1:fe12:3456".parse().unwrap()));
    assert!(!wire::is_solicited_node("ff02::2".parse().unwrap()));
}

// ---- IPv6 forwarding (docs/ipv6.md step 2b) --------------------------

fn a6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}
const GW6: &str = "2001:db8:ffff::1";
const H6: &str = "2001:db8:100::10"; // a LAN host
const G6: &str = "2001:db8:100:1::10"; // a guest host
const S6: &str = "2001:db8:9::1"; // a server outside

/// `router6()` with a WAN address and default route, GUAs on LAN and guest.
fn router6f() -> Forwarder {
    let mut fw = router6();
    fw.set_gua6(WAN, Some((a6("2001:db8:ffff::2"), 64)));
    fw.set_default_route6(Some((WAN, a6(GW6))));
    fw.set_gua6(LAN, Some((a6("2001:db8:100::1"), 64)));
    fw.set_gua6(GUEST, Some((a6("2001:db8:100:1::1"), 64)));
    fw
}

fn tcp6(src: &str, dst: &str, sport: u16, dport: u16, flags: u8, mss: Option<u16>) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    wire::put16(&mut t, 0, sport);
    wire::put16(&mut t, 2, dport);
    t[12] = 5 << 4;
    t[13] = flags;
    wire::put16(&mut t, 14, 64240);
    if let Some(m) = mss {
        t.extend_from_slice(&[2, 4, (m >> 8) as u8, m as u8]);
        t[12] = 6 << 4;
    }
    let c = wire::l4_checksum6(a6(src), a6(dst), PROTO_TCP, &t);
    wire::put16(&mut t, 16, c);
    t
}

fn udp6(src: &str, dst: &str, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    wire::put16(&mut u, 0, sport);
    wire::put16(&mut u, 2, dport);
    wire::put16(&mut u, 4, (8 + payload.len()) as u16);
    u.extend_from_slice(payload);
    let c = wire::l4_checksum6(a6(src), a6(dst), PROTO_UDP, &u);
    wire::put16(&mut u, 6, c);
    u
}

fn echo6(src: &str, dst: &str, kind: u8, id: u16) -> Vec<u8> {
    let mut e = vec![kind, 0, 0, 0, (id >> 8) as u8, id as u8, 0, 1];
    e.extend_from_slice(b"ping6");
    let c = wire::icmpv6_checksum(a6(src), a6(dst), &e);
    wire::put16(&mut e, 2, c);
    e
}

fn frame6(mac: Mac, src: &str, dst: &str, hop: u8, proto: u8, l4: &[u8]) -> Vec<u8> {
    ipv6_frame(mac, a6(src), a6(dst), hop, &[], proto, l4)
}

/// The forwarded or answered frame's view and its L4 checksum validity.
fn out6(f: &[u8], len: usize) -> (V6, bool) {
    let f = &f[..len];
    let v = V6::parse(f, ETH_HDR).unwrap();
    let seg = &f[v.l4..v.l4 + v.l4_len];
    let ok = match v.proto {
        PROTO_ICMPV6 => wire::icmpv6_checksum(v.src(f), v.dst(f), seg) == 0,
        p => wire::l4_checksum6(v.src(f), v.dst(f), p, seg) == 0,
    };
    (v, ok)
}

#[test]
fn ipv6_out_and_back_untranslated() {
    let mut fw = router6f();
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_TCP, &tcp6(H6, S6, 40000, 443, wire::TCP_SYN, None));
    let Verdict::Forward6 { egress, next_hop, len, class } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!((egress, next_hop), (WAN, a6(GW6)));
    let (v, ok) = out6(&f, len);
    assert!(ok, "checksum still valid");
    assert_eq!((v.src(&f), v.dst(&f), v.hop_limit(&f)), (a6(H6), a6(S6), 63));
    assert!(class.flow_hash != 0);
    // The answer comes back to the host directly (on-link).
    let mut r = frame6(WAN_MAC, S6, H6, 60, PROTO_TCP, &tcp6(S6, H6, 443, 40000, wire::TCP_SYN | wire::TCP_ACK, None));
    let Verdict::Forward6 { egress, next_hop, class: rc, .. } = run(&mut fw, 1, WAN, &mut r) else { panic!() };
    assert_eq!((egress, next_hop), (LAN, a6(H6)));
    assert_eq!(rc.flow_hash, class.flow_hash, "one CAKE flow both ways");
    assert_eq!((fw.ct6.len(), fw.ct.len()), (1, 0));
    // Echo out and its reply.
    let mut e = frame6(LAN_MAC, H6, S6, 64, PROTO_ICMPV6, &echo6(H6, S6, 128, 7));
    assert!(matches!(run(&mut fw, 2, LAN, &mut e), Verdict::Forward6 { egress: WAN, .. }));
    let mut e = frame6(WAN_MAC, S6, H6, 60, PROTO_ICMPV6, &echo6(S6, H6, 129, 7));
    assert!(matches!(run(&mut fw, 3, WAN, &mut e), Verdict::Forward6 { egress: LAN, .. }));
}

fn dns_to_router(from: Option<u8>) -> Redirect {
    Redirect { from, protos: proto::UDP | proto::TCP, lo: 53, hi: 53, to: RedirectTo::Router }
}

#[test]
fn ipv6_redirect_to_the_router_hands_the_packet_over_as_addressed() {
    let mut fw = router6f();
    // Control: without the redirect, DNS to the internet goes out.
    with_redirects(&mut fw, vec![]);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 40_000, 53, b"q"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    assert_eq!(fw.ct6.len(), 1);
    assert_eq!(fw.recheck(), 0, "control: nothing changed");
    with_redirects(&mut fw, vec![dns_to_router(None)]);
    assert_eq!(fw.recheck(), 1, "the redirect takes the tracked flow now");
    // UDP and TCP, from the LAN and the guest (whose zone may not use
    // the router's DNS over IPv6 here: the redirect lets it in), each
    // packet, unchanged, untracked.
    for (iface, mac, host) in [(LAN, LAN_MAC, H6), (GUEST, GUEST_MAC, G6)] {
        let mut f = frame6(mac, host, S6, 64, PROTO_UDP, &udp6(host, S6, 40_001, 53, b"q"));
        let before = f.clone();
        assert_eq!(run(&mut fw, 1, iface, &mut f), LOCAL, "UDP from {host}");
        assert_eq!(f, before, "still addressed to the server");
        let mut f = frame6(mac, host, S6, 64, PROTO_TCP, &tcp6(host, S6, 40_002, 53, wire::TCP_SYN, None));
        assert_eq!(run(&mut fw, 1, iface, &mut f), LOCAL, "TCP from {host}");
    }
    // Hop limit 1: the router is where it ends, no Time Exceeded.
    let mut f = frame6(LAN_MAC, H6, S6, 1, PROTO_UDP, &udp6(H6, S6, 40_003, 53, b"q"));
    assert_eq!(run(&mut fw, 1, LAN, &mut f), LOCAL);
    assert_eq!(fw.redirect_hits, [5], "every packet counts");
    assert_eq!(fw.ct6.len(), 0, "untracked");
    // No IPv6 on the WAN (no route out): redirected all the same.
    let mut fw = router6();
    fw.set_gua6(LAN, Some((a6("2001:db8:100::1"), 64)));
    with_redirects(&mut fw, vec![dns_to_router(None)]);
    assert_eq!(v6(&mut fw, LAN, frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 40_004, 53, b"q"))), LOCAL);
    with_redirects(&mut fw, vec![]);
    assert_eq!(v6(&mut fw, LAN, frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 40_004, 53, b"q"))), dropped(DropReason::NoRoute), "control");
}

#[test]
fn ipv6_redirect_to_the_router_leaves_other_traffic_alone() {
    let mut fw = router6f();
    fw.set_delegated6(Some((a6("2001:db8:100::"), 56)));
    with_redirects(&mut fw, vec![dns_to_router(None)]);
    let udp = |src: &str, dst: &str, dport: u16| udp6(src, dst, 40_010, dport, b"q");
    // Another port: out as addressed.
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp(H6, S6, 54));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    // Inside: another network, our ULA, our delegated prefix without a
    // network, multicast: never the router.
    for dst in [G6, "fd00:1:2:1::10", "2001:db8:100:5::1", "ff0e::fb"] {
        let mut f = frame6(LAN_MAC, H6, dst, 64, PROTO_UDP, &udp(H6, dst, 53));
        assert_ne!(run(&mut fw, 0, LAN, &mut f), LOCAL, "to {dst}");
    }
    // From the WAN: never.
    let mut f = frame6(WAN_MAC, S6, H6, 60, PROTO_UDP, &udp(S6, H6, 53));
    assert_ne!(run(&mut fw, 0, WAN, &mut f), LOCAL);
    assert_eq!(fw.redirect_hits, [0]);
    // Only from its zone (the guest's, 2).
    with_redirects(&mut fw, vec![dns_to_router(Some(2))]);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp(H6, S6, 53));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }), "LAN zone: out");
    let mut f = frame6(GUEST_MAC, G6, S6, 64, PROTO_UDP, &udp(G6, S6, 53));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), LOCAL, "guest zone: the router");
    // A host redirect is IPv4 only: IPv6 goes out as addressed.
    with_redirects(&mut fw, vec![Redirect { to: RedirectTo::Host { ip: NAS, port: None }, ..dns_to_router(None) }]);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 40_011, 53, b"q"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
}

#[test]
fn ipv6_zones_by_address() {
    let mut fw = router6f();
    fw.set_policy(Some(Policy {
        forward: vec![0, 0b001, 0b001],
        input: vec![Some(0), None, Some(svc::DNS)],
        ..Policy::default()
    }));
    fw.set_zone(GUEST, 1);
    const G6B: &str = "2001:db8:100:1::11";
    fw.set_addr_zones(GUEST, &[], &[(a6(G6), 128, 2)]);
    let mut f = frame6(GUEST_MAC, G6, H6, 64, PROTO_TCP, &tcp6(G6, H6, 5000, 22, wire::TCP_SYN, None));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), dropped(DropReason::Firewall), "zone 2 → lan");
    let mut f = frame6(GUEST_MAC, G6B, H6, 64, PROTO_TCP, &tcp6(G6B, H6, 5001, 22, wire::TCP_SYN, None));
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward6 { egress: LAN, .. }), "zone 1 → lan");
    let mut f = frame6(LAN_MAC, H6, G6, 64, PROTO_TCP, &tcp6(H6, G6, 6000, 22, wire::TCP_SYN, None));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Firewall), "lan → zone 2");
    // The router: zone 2 gets DNS only.
    let g = "2001:db8:100:1::1";
    assert_eq!(v6(&mut fw, GUEST, frame6(GUEST_MAC, G6, g, 64, PROTO_UDP, &udp6(G6, g, 5000, 123, b"x"))), dropped(DropReason::Input));
    assert_eq!(v6(&mut fw, GUEST, frame6(GUEST_MAC, G6B, g, 64, PROTO_UDP, &udp6(G6B, g, 5000, 123, b"x"))), LOCAL);
    // Recheck: G6B moved into zone 2 loses its LAN connection.
    fw.set_addr_zones(GUEST, &[], &[(a6(G6), 120, 2)]);
    assert_eq!(fw.recheck(), 1);
}

#[test]
fn ipv6_inbound_refused_and_zones() {
    let mut fw = router6f();
    // New from outside: refused (no rule, wan → lan not allowed).
    let mut f = frame6(WAN_MAC, S6, H6, 60, PROTO_TCP, &tcp6(S6, H6, 5000, 22, wire::TCP_SYN, None));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Firewall));
    // An unanswered "reply" (no SYN) is no way in either.
    let mut f = frame6(WAN_MAC, S6, H6, 60, PROTO_TCP, &tcp6(S6, H6, 443, 40000, wire::TCP_ACK, None));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Firewall));
    // Guest → WAN allowed, guest → LAN refused, LAN → guest allowed.
    let mut f = frame6(GUEST_MAC, G6, S6, 64, PROTO_UDP, &udp6(G6, S6, 5000, 53, b"q"));
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    let mut f = frame6(GUEST_MAC, G6, H6, 64, PROTO_UDP, &udp6(G6, H6, 5000, 53, b"q"));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), dropped(DropReason::Firewall));
    let mut f = frame6(LAN_MAC, H6, G6, 64, PROTO_UDP, &udp6(H6, G6, 5000, 53, b"q"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: GUEST, .. }));
    // A rule without addresses opens wan → lan TCP 22; a new policy
    // without it ends the connection (recheck).
    let mut p = fw.policy.clone().unwrap();
    p.rules = vec![Rule { from: Some(0), to: RuleTo::Zone(1), protos: proto::TCP, src: None, dst: None, dport: Some((22, 22)), action: Action::Accept, v6: Rule6::default() }];
    fw.set_policy(Some(p));
    let mut f = frame6(WAN_MAC, S6, H6, 60, PROTO_TCP, &tcp6(S6, H6, 5000, 22, wire::TCP_SYN, None));
    assert!(matches!(run(&mut fw, 0, WAN, &mut f), Verdict::Forward6 { egress: LAN, .. }));
    assert_eq!(fw.rule_hits, vec![1]);
    let n = fw.ct6.len();
    let mut p = fw.policy.clone().unwrap();
    p.rules.clear();
    fw.set_policy(Some(p));
    assert_eq!(fw.recheck(), 1);
    assert_eq!(fw.ct6.len(), n - 1);
}

#[test]
fn ipv6_pinhole_by_interface_identifier_and_prefix_rules() {
    let mut fw = router6f();
    let open = |fw: &mut Forwarder, dst: &str, port: u16| {
        let mut f = frame6(WAN_MAC, S6, dst, 60, PROTO_TCP, &tcp6(S6, dst, 5000, port, wire::TCP_SYN, None));
        matches!(run(fw, 0, WAN, &mut f), Verdict::Forward6 { egress: LAN, .. })
    };
    let mut p = fw.policy.clone().unwrap();
    p.rules = vec![
        // wan → lan TCP 8087 to interface identifier ::10, any prefix.
        Rule {
            from: Some(0),
            to: RuleTo::Zone(1),
            protos: proto::TCP,
            src: None,
            dst: None,
            dport: Some((8087, 8087)),
            action: Action::Accept,
            v6: Rule6 { dst_iid: Some(0x10), ..Rule6::default() },
        },
        // wan → lan TCP 22 from one IPv6 prefix only.
        Rule {
            from: Some(0),
            to: RuleTo::Zone(1),
            protos: proto::TCP,
            src: None,
            dst: None,
            dport: Some((22, 22)),
            action: Action::Accept,
            v6: Rule6 { src: Some((a6("2001:db8:9::"), 48)), ..Rule6::default() },
        },
        // An IPv4 rule never opens IPv6.
        Rule { from: Some(0), to: RuleTo::Zone(1), protos: proto::TCP, src: None, dst: Some((Ipv4Addr::new(192, 168, 1, 10), 32)), dport: Some((9000, 9000)), action: Action::Accept, v6: Rule6::default() },
    ];
    fw.set_policy(Some(p));
    assert!(open(&mut fw, H6, 8087), "the pinhole");
    assert!(!open(&mut fw, "2001:db8:100::11", 8087), "another interface identifier");
    assert!(!open(&mut fw, H6, 8086), "another port");
    assert!(open(&mut fw, H6, 22), "from the allowed prefix");
    assert!(!open(&mut fw, H6, 9000), "the IPv4 rule");
    // Renumbered: the same interface identifier under the new prefix.
    fw.set_gua6(LAN, Some((a6("2001:db8:200::1"), 64)));
    assert!(open(&mut fw, "2001:db8:200::10", 8087), "survives a new prefix");
    assert_eq!(fw.rule_hits, vec![2, 1, 0]);
}

#[test]
fn ipv6_static_routes() {
    let mut fw = router6f();
    // fd00:30::/64 behind a router on the LAN's ULA /64.
    let via = Ipv6Addr::new(0xfd00, 0x1, 0x2, 0, 0, 0, 0, 0x100);
    let behind = "fd00:30::5";
    fw.set_static_routes6(&[(a6("fd00:30::"), 64, via)]);
    // From the WAN side network (an allowed guest -> LAN would be
    // refused by zones; use LAN -> LAN-routed: same zone).
    let mut f = frame6(LAN_MAC, H6, behind, 64, PROTO_UDP, &udp6(H6, behind, 5000, 53, b"q"));
    let v = run(&mut fw, 0, LAN, &mut f); let Verdict::Forward6 { egress, next_hop, .. } = v else { panic!("not forwarded: {v:?}") };
    assert_eq!((egress, next_hop), (LAN, via));
    // A source behind it is no spoof on the LAN (a ULA: it never goes
    // out of the WAN, RFC 4193).
    assert!(!fw.spoofed6(LAN, a6(behind)));
    let mut f = frame6(LAN_MAC, behind, S6, 64, PROTO_UDP, &udp6(behind, S6, 5000, 53, b"q"));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Martian));
    // ...but from the WAN it is ours: spoofed.
    let mut f = frame6(WAN_MAC, behind, H6, 60, PROTO_UDP, &udp6(behind, H6, 5000, 53, b"q"));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Spoofed));
    // The router's /64 gone: the route goes with it.
    fw.set_ula6(LAN, None);
    let mut f = frame6(LAN_MAC, H6, behind, 64, PROTO_UDP, &udp6(H6, behind, 5000, 53, b"q"));
    assert!(!matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: LAN, .. }));
}

#[test]
fn ipv4_skips_ipv6_rules() {
    let p = Policy {
        rules: vec![Rule {
            from: None,
            to: RuleTo::Any,
            protos: proto::ANY,
            src: None,
            dst: None,
            dport: None,
            action: Action::Accept,
            v6: Rule6 { dst_iid: Some(1), ..Rule6::default() },
        }],
        ..Policy::default()
    };
    let any = Ipv4Addr::UNSPECIFIED;
    assert_eq!(p.rule(0, RuleTo::Zone(1), PROTO_TCP, any, any, Some(80)), None);
    assert!(p.rule6(0, RuleTo::Zone(1), PROTO_TCP, a6("::"), a6("2001:db8::1"), Some(80)).is_some());
}

#[test]
fn ipv6_hop_limit_and_packet_too_big() {
    let mut fw = router6f();
    let mut f = frame6(LAN_MAC, H6, S6, 1, PROTO_UDP, &udp6(H6, S6, 5000, 33434, b"x"));
    let Verdict::Forward6 { egress, next_hop, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!((egress, next_hop), (LAN, a6(H6)));
    let (v, ok) = out6(&f, len);
    assert!(ok);
    let m = &f[v.l4..];
    assert_eq!((m[0], m[1], v.src(&f), v.dst(&f)), (3, 0, a6("2001:db8:100::1"), a6(H6)), "Time Exceeded from our GUA");
    assert_eq!(wire::get_ip6(m, 8 + 8), a6(H6), "quotes the packet");
    // Too big for the WAN: Packet Too Big with its MTU.
    fw.set_mtu(WAN, 1400);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 5000, 9, &[7u8; 1400]));
    f.resize(f.len() + 100, 0);
    let len_in = f.len() - 164;
    let Verdict::Forward6 { len, .. } = fw.process(0, LAN, &mut f, len_in) else { panic!() };
    let (v, ok) = out6(&f, len);
    assert!(ok && len <= ETH_HDR + 1280);
    assert_eq!((f[v.l4], u32::from_be_bytes(f[v.l4 + 4..v.l4 + 8].try_into().unwrap())), (2, 1400));
    assert_eq!(fw.stats.icmp_errors_sent, 2);
    // The link's IPv6 MTU (the ISP's RA) counts if it is smaller, for IPv6
    // only, and also for the MSS of new connections.
    fw.set_mtu6(WAN, Some(1300));
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 5000, 9, &[7u8; 1300]));
    let Verdict::Forward6 { egress, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!(egress, LAN, "answered, not sent on");
    let (v, _) = out6(&f, f.len());
    assert_eq!((f[v.l4], u32::from_be_bytes(f[v.l4 + 4..v.l4 + 8].try_into().unwrap())), (2, 1300));
    assert_eq!(fw.mtu(WAN), 1400);
    fw.set_mtu6(WAN, Some(1500));
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 5000, 9, &[7u8; 1300]));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    // An ICMPv6 error never gets one back.
    let mut big = frame6(WAN_MAC, S6, H6, 1, PROTO_ICMPV6, &echo6(S6, H6, 1, 0));
    assert_eq!(run(&mut fw, 0, WAN, &mut big), dropped(DropReason::Invalid));
}

#[test]
fn ipv6_unused_part_of_the_delegated_prefix_is_unreachable() {
    let mut fw = router6f();
    let unused = "2001:db8:100:7::5";
    // Unknown prefix: out the default route.
    let mut f = frame6(LAN_MAC, H6, unused, 64, PROTO_UDP, &udp6(H6, unused, 5000, 9, b"x"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    fw.set_delegated6(Some((a6("2001:db8:100:12::"), 56))); // host bits ignored
    // From a network: destination unreachable, no route (1/0), from our GUA.
    let mut f = frame6(LAN_MAC, H6, unused, 64, PROTO_UDP, &udp6(H6, unused, 5000, 9, b"x"));
    let Verdict::Forward6 { egress, next_hop, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!((egress, next_hop), (LAN, a6(H6)));
    let (v, ok) = out6(&f, len);
    assert!(ok);
    assert_eq!((f[v.l4], f[v.l4 + 1], v.src(&f)), (1, 0, a6("2001:db8:100::1")));
    assert_eq!(fw.stats.unreachable6, 1);
    // From the ISP (the loop it would start): back to the WAN, not forwarded.
    let mut f = frame6(WAN_MAC, S6, unused, 64, PROTO_UDP, &udp6(S6, unused, 5000, 9, b"x"));
    let Verdict::Forward6 { egress, .. } = run(&mut fw, 0, WAN, &mut f) else { panic!() };
    assert_eq!(egress, WAN);
    let (v, _) = out6(&f, len);
    assert_eq!(f[v.l4], 1);
    // An ICMPv6 error to it: dropped silently.
    let mut f = frame6(WAN_MAC, S6, unused, 64, PROTO_ICMPV6, &[1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::NoRoute));
    // The networks' /64s and everything outside still route.
    let mut f = frame6(WAN_MAC, S6, H6, 64, PROTO_UDP, &udp6(S6, H6, 9, 5000, b"x"));
    assert!(!matches!(run(&mut fw, 0, WAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 5001, 9, b"x"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    fw.set_delegated6(None);
    let mut f = frame6(LAN_MAC, H6, unused, 64, PROTO_UDP, &udp6(H6, unused, 5000, 9, b"x"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
}

#[test]
fn ipv6_related_error_reaches_the_host() {
    let mut fw = router6f();
    let syn = tcp6(H6, S6, 40000, 443, wire::TCP_SYN, None);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_TCP, &syn);
    run(&mut fw, 0, LAN, &mut f);
    // A Packet Too Big from a router on the way, quoting our packet.
    let quoted = &frame6(LAN_MAC, H6, S6, 63, PROTO_TCP, &syn)[ETH_HDR..ETH_HDR + 40 + 20];
    let mut ptb = vec![2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    ptb.extend_from_slice(quoted);
    let hop = "2001:db8:7::1";
    let c = wire::icmpv6_checksum(a6(hop), a6(H6), &ptb);
    wire::put16(&mut ptb, 2, c);
    let mut e = frame6(WAN_MAC, hop, H6, 60, PROTO_ICMPV6, &ptb);
    assert!(matches!(run(&mut fw, 1, WAN, &mut e), Verdict::Forward6 { egress: LAN, .. }));
    // The same to another host of the network: not its flow, invalid
    // (else any server a host here talks to reaches all the others).
    let victim = "2001:db8:100::50";
    wire::put16(&mut ptb, 2, 0);
    let c = wire::icmpv6_checksum(a6(hop), a6(victim), &ptb);
    wire::put16(&mut ptb, 2, c);
    let mut e = frame6(WAN_MAC, hop, victim, 60, PROTO_ICMPV6, &ptb);
    assert_eq!(run(&mut fw, 1, WAN, &mut e), dropped(DropReason::Invalid));
    // About a flow we never saw: invalid.
    let other = &frame6(LAN_MAC, H6, S6, 63, PROTO_TCP, &tcp6(H6, S6, 40001, 443, wire::TCP_SYN, None))[ETH_HDR..ETH_HDR + 60];
    let mut ptb = vec![2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    ptb.extend_from_slice(other);
    let c = wire::icmpv6_checksum(a6(hop), a6(H6), &ptb);
    wire::put16(&mut ptb, 2, c);
    let mut e = frame6(WAN_MAC, hop, H6, 60, PROTO_ICMPV6, &ptb);
    assert_eq!(run(&mut fw, 1, WAN, &mut e), dropped(DropReason::Invalid));
}

#[test]
fn ipv6_errors_about_a_ping_reach_the_host_on_its_shard() {
    let mut fw = router6f();
    let hop = "2001:db8:7::1";
    // Time exceeded (traceroute -I) quoting an ICMPv6 message of ours.
    let about = |msg: &[u8]| {
        let mut e = vec![3u8, 0, 0, 0, 0, 0, 0, 0];
        let q = frame6(LAN_MAC, H6, S6, 1, PROTO_ICMPV6, msg);
        e.extend_from_slice(&q[ETH_HDR..q.len() - 64]);
        let c = wire::icmpv6_checksum(a6(hop), a6(H6), &e);
        wire::put16(&mut e, 2, c);
        frame6(WAN_MAC, hop, H6, 60, PROTO_ICMPV6, &e)
    };
    let shard = |role: Role, f: &[u8]| shard_of(role, &f[..f.len() - 64], 16, 42, &ShardHints::default());
    let mut used = alloc::collections::BTreeSet::new();
    for id in 1..=20u16 {
        let ping = echo6(H6, S6, wire::ICMPV6_ECHO_REQUEST, id);
        let mut out = frame6(LAN_MAC, H6, S6, 64, PROTO_ICMPV6, &ping);
        let mut e = about(&ping);
        let k = shard(Role::Lan, &out);
        assert_eq!(shard(Role::Wan, &e), k, "id {id}");
        used.insert(k);
        assert_eq!(run(&mut fw, 0, WAN, &mut e.clone()), dropped(DropReason::Invalid), "no such ping yet");
        assert!(matches!(run(&mut fw, 0, LAN, &mut out), Verdict::Forward6 { .. }));
        let Verdict::Forward6 { egress, next_hop, .. } = run(&mut fw, 1, WAN, &mut e) else { panic!("id {id}") };
        assert_eq!((egress, next_hop), (LAN, a6(H6)));
    }
    assert!(used.len() > 4, "spread: {used:?}");
    // About a message that is no ping (an error): never related.
    let mut e = about(&echo6(H6, S6, 1, 1));
    assert!(matches!(run(&mut fw, 1, WAN, &mut e), Verdict::Drop(_)));
}

#[test]
fn ipv6_errors_quoting_extension_headers_reach_the_host() {
    let mut fw = router6f();
    let dgram = udp6(H6, S6, 5000, 4433, b"");
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &dgram);
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { .. }));
    let hop = "2001:db8:7::1";
    let ptb_about = |fw: &mut Forwarder, quoted: &[u8]| {
        let mut ptb = vec![2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
        ptb.extend_from_slice(quoted);
        let c = wire::icmpv6_checksum(a6(hop), a6(H6), &ptb);
        wire::put16(&mut ptb, 2, c);
        let mut e = frame6(WAN_MAC, hop, H6, 60, PROTO_ICMPV6, &ptb);
        run(fw, 1, WAN, &mut e)
    };
    // The first fragment of a large datagram of that flow (RFC 8201):
    // Fragment header, then the UDP header.
    let first = [(44u8, vec![0, 0, 0, 1, 0, 0, 0, 9]), (60u8, vec![0, 0, 1, 4, 0, 0, 0, 0])];
    let q = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 63, &first, PROTO_UDP, &dgram);
    assert!(matches!(ptb_about(&mut fw, &q[ETH_HDR..q.len() - 64]), Verdict::Forward6 { egress: LAN, .. }));
    // The lab's negative control (icmp6_ext=0): dropped, as before.
    fw.icmp6_ext = false;
    assert!(matches!(ptb_about(&mut fw, &q[ETH_HDR..q.len() - 64]), Verdict::Drop(_)));
    fw.icmp6_ext = true;
    // A later fragment carries no ports: not related to anything.
    let later = [(44u8, vec![0, 0, 0x05, 0x01, 0, 0, 0, 9])];
    let q = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 63, &later, PROTO_UDP, &dgram);
    assert!(matches!(ptb_about(&mut fw, &q[ETH_HDR..q.len() - 64]), Verdict::Drop(_)));
    // Another flow behind the same headers: invalid.
    let other = udp6(H6, S6, 5001, 4433, b"");
    let q = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 63, &first, PROTO_UDP, &other);
    assert_eq!(ptb_about(&mut fw, &q[ETH_HDR..q.len() - 64]), dropped(DropReason::Invalid));
}

#[test]
fn ipv6_reject_rules_answer() {
    let mut fw = router6f();
    rejecting(&mut fw, Action::Reject, true);
    let g = "2001:db8:100:1::5"; // a guest host
    let parse = |f: &[u8]| Ipv6View::parse(f, ETH_HDR).unwrap();
    // TCP 80 to the WAN, refused by a reject rule: a RST back.
    let mut f = frame6(GUEST_MAC, g, S6, 64, PROTO_TCP, &tcp6(g, S6, 40000, 80, TCP_SYN, None));
    let Verdict::Forward6 { egress, len, .. } = run(&mut fw, 0, GUEST, &mut f) else { panic!("no RST") };
    let r = &f[..len];
    let v = parse(r);
    assert_eq!((egress, v.proto, v.src(r), v.dst(r)), (GUEST, PROTO_TCP, a6(S6), a6(g)));
    assert_eq!(r[v.l4 + 13], wire::TCP_RST | TCP_ACK);
    assert_eq!(wire::get16(r, v.l4 + 2), 40000);
    assert_eq!(wire::l4_checksum6(v.src(r), v.dst(r), PROTO_TCP, &r[v.l4..]), 0, "checksum");
    // UDP 161: ICMPv6 port unreachable (1/4).
    let mut f = frame6(GUEST_MAC, g, S6, 64, PROTO_UDP, &udp6(g, S6, 40000, 161, b"x"));
    let Verdict::Forward6 { len, .. } = run(&mut fw, 0, GUEST, &mut f) else { panic!("no unreachable") };
    let v = parse(&f[..len]);
    assert_eq!((v.proto, f[v.l4], f[v.l4 + 1]), (PROTO_ICMPV6, 1, 4));
    // Refused input of a rejecting zone (guest: DHCP + DNS): answered.
    let mut f = frame6(GUEST_MAC, g, "2001:db8:100:1::1", 64, PROTO_TCP, &tcp6(g, "2001:db8:100:1::1", 40001, 80, TCP_SYN, None));
    let Verdict::Forward6 { len, .. } = run(&mut fw, 0, GUEST, &mut f) else { panic!("input not answered") };
    assert_eq!(f[parse(&f[..len]).l4 + 13], wire::TCP_RST | TCP_ACK);
    assert_eq!(fw.stats.rejected, 3);
    // A RST is never answered; drop rules stay silent.
    let mut f = frame6(GUEST_MAC, g, S6, 64, PROTO_TCP, &tcp6(g, S6, 40002, 80, wire::TCP_RST, None));
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Drop(_)));
    rejecting(&mut fw, Action::Drop, false);
    let mut f = frame6(GUEST_MAC, g, S6, 64, PROTO_TCP, &tcp6(g, S6, 40003, 80, TCP_SYN, None));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), dropped(DropReason::Firewall));
}

#[test]
fn ipv6_wan_boundary() {
    let mut fw = router6f();
    fw.set_delegated6(Some((a6("2001:db8:100::"), 56)));
    // ULAs never cross the WAN, either way (RFC 4193 §4.3).
    let mut f = frame6(WAN_MAC, "fd99::5", H6, 60, PROTO_UDP, &udp6("fd99::5", H6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Martian));
    let mut f = frame6(LAN_MAC, H6, "fd99::5", 64, PROTO_UDP, &udp6(H6, "fd99::5", 1, 2, b""));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Martian));
    // ...but the WAN link's own ULA prefix (an upstream router's) is fine.
    fw.set_ula6(WAN, Some(a6("fdaa::2")));
    let mut f = frame6(LAN_MAC, H6, "fdaa::5", 64, PROTO_UDP, &udp6(H6, "fdaa::5", 1, 2, b""));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    // The unused rest of the delegated prefix is ours: spoofed from the WAN.
    let mut f = frame6(WAN_MAC, "2001:db8:100:80::5", H6, 60, PROTO_UDP, &udp6("2001:db8:100:80::5", H6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Spoofed));
    // Never on the wire: the unspecified destination, IPv4-mapped ones.
    for dst in ["::", "::ffff:198.51.100.7"] {
        let mut f = frame6(LAN_MAC, H6, dst, 64, PROTO_UDP, &udp6(H6, dst, 1, 2, b""));
        assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Martian), "{dst}");
    }
}

#[test]
fn icmp6_errors_from_a_global_address_without_one_on_the_wan() {
    // Prefix delegation, no address on the WAN link but its link-local:
    // time exceeded for an inbound traceroute comes from a global one
    // (RFC 4443 §2.2), not fe80 (which the ISP would not route).
    let mut fw = router6f();
    fw.set_gua6(WAN, None);
    let mut f = frame6(WAN_MAC, S6, H6, 1, PROTO_UDP, &udp6(S6, H6, 40000, 33434, b"t"));
    let Verdict::Forward6 { egress: WAN, len, .. } = run(&mut fw, 0, WAN, &mut f) else { panic!("no time exceeded") };
    let v = Ipv6View::parse(&f[..len], ETH_HDR).unwrap();
    assert_eq!((f[v.l4], v.src(&f[..len])), (3, a6("2001:db8:100::1")));
}

#[test]
fn ipv6_spoofing_and_never_forwarded() {
    let mut fw = router6f();
    // From the WAN with one of our networks' sources.
    let mut f = frame6(WAN_MAC, "2001:db8:100:1::5", S6, 60, PROTO_UDP, &udp6("2001:db8:100:1::5", S6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Spoofed));
    // From the LAN with a source outside its /64s (another network's, or anything).
    for src in ["2001:db8:100:1::5", "2001:db8:999::5", "fd00:1:2:1::5"] {
        let mut f = frame6(LAN_MAC, src, S6, 64, PROTO_UDP, &udp6(src, S6, 1, 2, b""));
        assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Spoofed), "{src}");
    }
    // The ULA /64 is the network's too (not spoofed), but a unique
    // local address never leaves through the WAN (RFC 4193 §4.3).
    let ula_host = "fd00:1:2::77";
    assert!(!fw.spoofed6(LAN, a6(ula_host)));
    let mut f = frame6(LAN_MAC, ula_host, S6, 64, PROTO_UDP, &udp6(ula_host, S6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Martian));
    // Off (the lab's negative control): passes.
    fw.lan_antispoof = false;
    let mut f = frame6(LAN_MAC, "2001:db8:999::5", S6, 64, PROTO_UDP, &udp6("2001:db8:999::5", S6, 1, 2, b""));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { .. }));
    // Link-local never leaves its link.
    let mut f = frame6(LAN_MAC, "fe80::9", S6, 64, PROTO_UDP, &udp6("fe80::9", S6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Invalid));
    // Nowhere to go without a default route.
    fw.set_default_route6(None);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::NoRoute));
}

#[test]
fn ipv6_off_on_one_network() {
    // `network.ipv6 = false` for the guest: no addresses there.
    let mut fw = router6f();
    fw.set_ula6(GUEST, None);
    fw.set_gua6(GUEST, None);
    // Not even anti-spoofing off lets it out, and nothing reaches the
    // router there: neither its link-local address nor ND.
    fw.lan_antispoof = false;
    let g = "2001:db8:100:1::5";
    let mut f = frame6(GUEST_MAC, g, S6, 64, PROTO_UDP, &udp6(g, S6, 1, 2, b""));
    assert_eq!(run(&mut fw, 0, GUEST, &mut f), dropped(DropReason::Unsupported));
    let ll = wire::link_local(GUEST_MAC);
    let f = ipv6_frame(GUEST_MAC, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9), ll, 64, &[], PROTO_UDP, &l4(1000, 53));
    assert_eq!(v6(&mut fw, GUEST, f), dropped(DropReason::Unsupported));
    let rs = ipv6_frame([0x33, 0x33, 0, 0, 0, 2], Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9), Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2), 255, &[], PROTO_ICMPV6, &icmp6(wire::ICMPV6_ROUTER_SOLICIT));
    assert_eq!(v6(&mut fw, GUEST, rs), dropped(DropReason::Unsupported));
    // Its old /64: without the delegated prefix known, the default
    // route (to the ISP, which routes it back); with it, unreachable.
    let mut f = frame6(LAN_MAC, H6, g, 64, PROTO_UDP, &udp6(H6, g, 1, 2, b""));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    fw.set_delegated6(Some((a6("2001:db8:100::"), 56)));
    let mut f = frame6(LAN_MAC, H6, g, 64, PROTO_UDP, &udp6(H6, g, 1, 2, b""));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: LAN, .. }), "destination unreachable back");
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 1, 2, b""));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { .. }));
    // Back on: the guest forwards again.
    fw.set_gua6(GUEST, Some((a6("2001:db8:100:1::1"), 64)));
    let mut f = frame6(GUEST_MAC, g, S6, 64, PROTO_UDP, &udp6(g, S6, 1, 2, b""));
    assert!(matches!(run(&mut fw, 0, GUEST, &mut f), Verdict::Forward6 { .. }));
}

#[test]
fn ipv6_mss_clamped_and_later_fragments_dropped() {
    let mut fw = router6f();
    fw.set_mtu(WAN, 1400);
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_TCP, &tcp6(H6, S6, 40000, 443, wire::TCP_SYN, Some(1440)));
    let Verdict::Forward6 { len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    let (v, ok) = out6(&f, len);
    assert!(ok, "checksum after the clamp");
    assert_eq!(wire::get16(&f, v.l4 + 22), 1340, "MTU 1400 − 60");
    let later = (44u8, vec![0u8, 0, 0, 8, 0, 0, 0, 7]);
    let mut f = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 64, &[later], PROTO_UDP, &[0u8; 16]);
    assert_eq!(run(&mut fw, 0, LAN, &mut f), dropped(DropReason::Fragment));
}

#[test]
fn ipv6_both_directions_share_a_shard() {
    let hints = ShardHints::default();
    for i in 0..200u16 {
        let out = frame6(LAN_MAC, H6, S6, 64, PROTO_TCP, &tcp6(H6, S6, 40000 + i, 443, wire::TCP_ACK, None));
        let back = frame6(WAN_MAC, S6, H6, 60, PROTO_TCP, &tcp6(S6, H6, 443, 40000 + i, wire::TCP_ACK, None));
        let (a, b) = (shard_of(Role::Lan, &out, 16, 42, &hints), shard_of(Role::Wan, &back, 16, 42, &hints));
        assert_eq!(a, b, "flow {i}");
    }
    let spread: alloc::collections::BTreeSet<usize> = (0..200u16)
        .map(|i| shard_of(Role::Lan, &frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 1000 + i, 53, b"")), 16, 42, &hints))
        .collect();
    assert!(spread.len() > 8, "spread over the shards: {spread:?}");
}

/// Behind destination options a later fragment's Next Header is not
/// TCP: the first fragment's length says whether it overlaps.
#[test]
fn ipv6_fragments_must_not_overlap_the_first() {
    let mut fw = router6f();
    // Fragment header (next: destination options), `body` at `off` * 8.
    let frag = |off: u16, more: u16, body: &[u8]| {
        let mut x = vec![60u8, 0, 0, 0, 0, 0, 0, 9];
        wire::put16(&mut x, 2, off << 3 | more);
        x.extend_from_slice(body);
        frame6(LAN_MAC, H6, S6, 64, 44, &x)
    };
    let mut first = vec![PROTO_TCP, 0, 1, 4, 0, 0, 0, 0]; // PadN
    first.extend_from_slice(&tcp6(H6, S6, 40000, 443, TCP_SYN, None));
    first.extend_from_slice(&[0; 4]); // 32 bytes: offset 4 comes next
    let mut f = frag(0, 1, &first);
    assert!(matches!(crate::frag::classify(1, &f), crate::frag::Kind::First(_)));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: WAN, .. }));
    let d = fw.take_fragment().unwrap();
    for off in 1..=5u16 {
        let mut l = frag(off, 0, &[0; 24]);
        let n = l.len() - 64;
        assert!(matches!(crate::frag::classify(1, &l[..n]), crate::frag::Kind::Later(_)), "{off}");
        let v = fw.forward_fragment(1, LAN, &mut l, n, &d);
        if off < 4 {
            assert_eq!(v, dropped(DropReason::Fragment), "{off} overlaps");
        } else {
            assert!(matches!(v, Verdict::Forward6 { egress: WAN, .. }), "{off} follows");
        }
    }
}

/// What IPv4 refuses too: our networks' sources from the WAN (to the
/// router), unicast in a multicast frame, MLD queries from afar.
#[test]
fn ipv6_wan_sources_group_frames_and_mld_queries() {
    let mut fw = router6f();
    let ping = |src: &str| frame6(WAN_MAC, src, "2001:db8:ffff::2", 64, PROTO_ICMPV6, &echo6(src, "2001:db8:ffff::2", 129, 7));
    assert_eq!(run(&mut fw, 0, WAN, &mut ping(S6)), LOCAL);
    assert_eq!(run(&mut fw, 0, WAN, &mut ping(GW6)), LOCAL, "the WAN's own prefix");
    assert_eq!(run(&mut fw, 0, WAN, &mut ping("fe80::99")), LOCAL);
    for ours in [H6, G6] {
        assert_eq!(run(&mut fw, 0, WAN, &mut ping(ours)), dropped(DropReason::Spoofed), "{ours}");
    }
    let out = |mac| frame6(mac, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 4000, 443, b"q"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut out(LAN_MAC)), Verdict::Forward6 { egress: WAN, .. }));
    assert_eq!(run(&mut fw, 0, LAN, &mut out([0x33, 0x33, 0, 0, 0, 1])), dropped(DropReason::Martian));
    let query = |src: &str, dst: &str, hop| frame6(WAN_MAC, src, dst, hop, PROTO_ICMPV6, &icmp6(wire::ICMPV6_MLD_QUERY));
    assert_eq!(run(&mut fw, 0, WAN, &mut query("fe80::99", "ff02::1", 1)), LOCAL);
    for (src, dst, hop) in [(S6, "2001:db8:ffff::2", 1), (S6, "ff02::1", 1), ("fe80::99", "ff02::1", 64), ("::", "ff02::1", 1)] {
        assert_eq!(run(&mut fw, 0, WAN, &mut query(src, dst, hop)), dropped(DropReason::Invalid), "{src} {dst} {hop}");
    }
}

#[test]
fn ipv6_fragments_follow_the_first() {
    let mut fw = router6f();
    // First fragment of a UDP datagram out: forwarded and recorded.
    let first_hdr = (44u8, vec![0u8, 0, 0, 1, 0, 0, 0x12, 0x34]); // offset 0, M, id 0x1234
    let mut f = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 64, &[first_hdr], PROTO_UDP, &udp6(H6, S6, 5000, 53, &[1u8; 64]));
    let Verdict::Forward6 { egress, next_hop, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    assert_eq!((egress, next_hop), (WAN, a6(GW6)));
    let Some(d @ frag::Decision::V6(_)) = fw.take_fragment() else { panic!("no decision") };
    assert_eq!(fw.take_fragment(), None, "taken");
    // A later one goes the same way, one hop less.
    let later_hdr = (44u8, vec![0u8, 0, 0, 9 << 3, 0, 0, 0x12, 0x34]); // offset 9, last
    let mut l = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 64, core::slice::from_ref(&later_hdr), PROTO_UDP, &[2u8; 32]);
    let n = l.len() - 64;
    let Verdict::Forward6 { egress, len, .. } = fw.forward_fragment(1, LAN, &mut l, n, &d) else { panic!() };
    assert_eq!(egress, WAN);
    assert_eq!(V6::parse(&l[..len], ETH_HDR).unwrap().hop_limit(&l), 63);
    // Without the connection (it ended), or with fragments off: dropped.
    fw.ct6.remove(0);
    let mut l2 = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 64, &[later_hdr], PROTO_UDP, &[2u8; 32]);
    assert_eq!(fw.forward_fragment(2, LAN, &mut l2, n, &d), dropped(DropReason::Fragment));
    fw.fragments = false;
    let first_hdr = (44u8, vec![0u8, 0, 0, 1, 0, 0, 0x12, 0x35]);
    let mut f = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 64, &[first_hdr], PROTO_UDP, &udp6(H6, S6, 5001, 53, &[1u8; 64]));
    assert_eq!(run(&mut fw, 3, LAN, &mut f), dropped(DropReason::Fragment));
    // An atomic fragment is a whole packet.
    fw.fragments = true;
    let atomic = (44u8, vec![0u8, 0, 0, 0, 0, 0, 0x12, 0x36]);
    let mut f = ipv6_frame(LAN_MAC, a6(H6), a6(S6), 64, &[atomic], PROTO_UDP, &udp6(H6, S6, 5002, 53, b"q"));
    assert!(matches!(run(&mut fw, 4, LAN, &mut f), Verdict::Forward6 { .. }));
    assert_eq!(fw.take_fragment(), None);
}

#[test]
fn ipv6_wan_dhcpv6_client_and_prefix_change() {
    let mut fw = router6f();
    // The DHCPv6 server answers the router's client on port 546.
    let isp_ll = "fe80::99";
    let wan_ll = alloc::format!("{}", wire::link_local(WAN_MAC));
    let mut f = frame6(WAN_MAC, isp_ll, &wan_ll, 255, PROTO_UDP, &udp6(isp_ll, &wan_ll, 547, 546, b"reply"));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), LOCAL);
    let mut f = frame6(WAN_MAC, isp_ll, &wan_ll, 255, PROTO_UDP, &udp6(isp_ll, &wan_ll, 547, 545, b"no"));
    assert_eq!(run(&mut fw, 0, WAN, &mut f), dropped(DropReason::Input));
    // A connection in the LAN's global /64, then a new prefix there: gone.
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 5000, 53, b"q"));
    run(&mut fw, 0, LAN, &mut f);
    // (to the guest network: a ULA never goes out of the WAN)
    let mut u = frame6(LAN_MAC, "fd00:1:2::77", "fd00:1:2:1::100", 64, PROTO_UDP, &udp6("fd00:1:2::77", "fd00:1:2:1::100", 5000, 53, b"q"));
    assert!(matches!(run(&mut fw, 0, LAN, &mut u), Verdict::Forward6 { egress: GUEST, .. }));
    assert_eq!(fw.ct6.len(), 2);
    fw.set_gua6(LAN, Some((a6("2001:db8:200::1"), 64)));
    assert_eq!(fw.ct6.len(), 1, "only the ULA one stays");
}

// ---- review of 2026-12-28 --------------------------------------------

#[test]
fn a_subnet_moved_to_another_network_keeps_its_route() {
    // One save: the LAN's slot (set first) takes the guests' subnet,
    // the guests get another.
    let mut fw = router6f();
    fw.set_addr(LAN, Some((ROUTER_GUEST, 24)));
    fw.set_addr(GUEST, Some((Ipv4Addr::new(10, 44, 0, 1), 24)));
    assert_eq!(fw.routes.lookup(GUEST_HOST).unwrap().egress, LAN);
    assert_eq!(fw.routes.lookup(Ipv4Addr::new(10, 44, 0, 9)).unwrap().egress, GUEST);
    fw.set_gua6(LAN, Some((a6("2001:db8:100:1::1"), 64)));
    fw.set_gua6(GUEST, Some((a6("2001:db8:100:2::1"), 64)));
    assert_eq!(fw.routes6.lookup(a6(G6)).unwrap().egress, LAN);
    assert_eq!(fw.routes6.lookup(a6("2001:db8:100:2::9")).unwrap().egress, GUEST);
    // A lease that overlapped a network goes: the network has it again.
    let mut fw = router();
    fw.set_addr(WAN, Some((Ipv4Addr::new(192, 168, 1, 250), 24)));
    fw.set_addr(WAN, None);
    assert_eq!(fw.routes.lookup(HOST).unwrap().egress, LAN);
}

#[test]
fn a_port_forward_into_an_uplink_network_answers_through_the_wan() {
    let mut fw = tunneled();
    let mut p = fw.policy.clone().unwrap();
    p.forwards = vec![fwd(8443, 8443, Some(443), None, true)];
    fw.set_policy(Some(p));
    fw.set_uplink(uplink_for(&[LAN]));
    let mut f = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 5000, 8443, TCP_SYN);
    assert!(matches!(run(&mut fw, 0, WAN, &mut f), Verdict::Forward { egress: LAN, .. }));
    let mut r = tcp_frame(LAN_MAC, NAS, SERVER, 443, 5000, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress, next_hop, len, .. } = run(&mut fw, 1, LAN, &mut r) else { panic!("not forwarded") };
    assert_eq!((egress, next_hop), (WAN, GW));
    assert_eq!(ports(&r[..len]), (ROUTER_WAN, 8443, SERVER, 5000));
    // Its own connections still go into the tunnel, and one from before
    // the uplink does not go on through the WAN.
    assert_eq!(out(&mut fw, LAN, LAN_MAC, NAS, 40001).0, TUN);
    fw.set_uplink(None);
    assert_eq!(out(&mut fw, LAN, LAN_MAC, NAS, 40002).0, WAN);
    fw.set_uplink(uplink_for(&[LAN]));
    let mut f = tcp_frame(LAN_MAC, NAS, SERVER, 40002, 80, TCP_ACK);
    assert!(!matches!(run(&mut fw, 2, LAN, &mut f), Verdict::Forward { egress: WAN, .. }));
}

#[test]
fn a_rule_from_the_wan_to_a_host_inside_keeps_one_shard() {
    let internal = [(ROUTER_LAN, 24), (ROUTER_TUN, 24)];
    let hints = ShardHints { internal: &internal, wan: Some(ROUTER_WAN), ..Default::default() };
    let mut fws = shards();
    for fw in &mut fws {
        fw.set_policy(Some(Policy { forward: vec![0b010, 0b001], input: vec![None, None], ..Policy::default() }));
    }
    for i in 0..64u16 {
        let mut f = tcp_frame(WAN_MAC, SERVER, HOST, 30_000 + i, 22 + i, TCP_SYN);
        let len = f.len() - 64;
        let k = shard_of(Role::Wan, &f[..len], SHARDS, 42, &hints);
        let Verdict::Forward { egress: LAN, len, .. } = fws[k].process(0, WAN, &mut f, len) else { panic!("SYN {i}") };
        // The host's error about it, and its answer.
        let e = icmp_about(LAN_MAC, HOST, SERVER, ICMP_DEST_UNREACH, 3, &f[..len]);
        assert_eq!(shard_of(Role::Lan, &e[..e.len() - 64], SHARDS, 42, &hints), k, "error from inside {i}");
        let mut r = tcp_frame(LAN_MAC, HOST, SERVER, 22 + i, 30_000 + i, TCP_SYN | TCP_ACK);
        let len = r.len() - 64;
        assert_eq!(shard_of(Role::Lan, &r[..len], SHARDS, 42, &hints), k, "answer {i}");
        let Verdict::Forward { egress: WAN, len, .. } = fws[k].process(1, LAN, &mut r, len) else { panic!("answer {i}") };
        assert_eq!(ports(&r[..len]).0, HOST, "not translated");
        let e = icmp_about(WAN_MAC, GW, HOST, ICMP_DEST_UNREACH, 4, &r[..len]);
        assert_eq!(shard_of(Role::Wan, &e[..e.len() - 64], SHARDS, 42, &hints), k, "error from outside {i}");
        // To an address of the router (masqueraded: the WAN's, the
        // tunnel's for an uplink) the port names the shard, as before.
        for me in [ROUTER_WAN, ROUTER_TUN] {
            let f = tcp_frame(WAN_MAC, SERVER, me, 443, 20_000 + i, TCP_ACK);
            assert_eq!(shard_of(Role::Wan, &f[..f.len() - 64], SHARDS, 42, &hints), usize::from(20_000 + i) % SHARDS);
        }
    }
}

#[test]
fn an_error_from_a_router_inside_leaves_with_the_wan_address() {
    let mut fw = router();
    fw.set_static_routes(&[LAB]);
    let mut f = tcp_frame(LAN_MAC, LAB_HOST, SERVER, 7000, 80, TCP_SYN);
    let Verdict::Forward { egress: WAN, len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    let port = ports(&f[..len]).1;
    let mut r = tcp_frame(WAN_MAC, SERVER, ROUTER_WAN, 80, port, TCP_SYN | TCP_ACK);
    let Verdict::Forward { egress: LAN, len, .. } = run(&mut fw, 1, WAN, &mut r) else { panic!() };
    // The router behind which the host is: "fragmentation needed".
    let mut e = icmp_about(LAN_MAC, LAB_GW, SERVER, ICMP_DEST_UNREACH, 4, &r[..len]);
    let Verdict::Forward { egress, len, .. } = run(&mut fw, 2, LAN, &mut e) else { panic!() };
    let e = &e[..len];
    let v = view(e);
    assert_eq!((egress, v.src(e), v.dst(e)), (WAN, ROUTER_WAN, SERVER));
    assert_eq!(wire::get_ip(e, v.l4 + 8 + 16), ROUTER_WAN, "about the packet as the server sent it");
    assert!(checksums_ok(e));
}

#[test]
fn a_recheck_keeps_ipv6_connections_through_a_router_on_the_network() {
    let mut fw = router6f();
    let via = Ipv6Addr::new(0xfd00, 0x1, 0x2, 0, 0, 0, 0, 0x100);
    let behind = "fd00:30::5";
    fw.set_static_routes6(&[(a6("fd00:30::"), 64, via)]);
    let mut f = frame6(LAN_MAC, H6, behind, 64, PROTO_TCP, &tcp6(H6, behind, 5000, 22, TCP_SYN, None));
    assert!(matches!(run(&mut fw, 0, LAN, &mut f), Verdict::Forward6 { egress: LAN, .. }));
    assert_eq!(fw.recheck(), 0);
    let mut f = frame6(LAN_MAC, H6, behind, 64, PROTO_TCP, &tcp6(H6, behind, 5000, 22, TCP_ACK, None));
    assert!(matches!(run(&mut fw, 1, LAN, &mut f), Verdict::Forward6 { egress: LAN, .. }));
    // Without the route nothing would start it.
    fw.set_static_routes6(&[]);
    fw.set_gua6(LAN, Some((a6("fd00:30::1"), 64)));
    assert_eq!(fw.ct6.iter().filter(|c| fw.still_allowed6(&c.orig)).count(), 0);
}

/// RFC 5508 REQ-6: an error is no answer and keeps nothing alive.
#[test]
fn an_icmp_error_does_not_count_as_an_answer() {
    let mut fw = router();
    let mut f = to(LAN_MAC, ipv4_frame(HOST, SERVER, PROTO_UDP, 64, &udp_datagram(HOST, SERVER, 5000, 6881, b"q")));
    let Verdict::Forward { len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    let before = fw.ct.iter().next().unwrap().expires;
    let mut e = icmp_about(WAN_MAC, SERVER, ROUTER_WAN, ICMP_DEST_UNREACH, 3, &f[..len]);
    assert!(matches!(run(&mut fw, 1000, WAN, &mut e), Verdict::Forward { egress: LAN, .. }));
    let c = fw.ct.iter().next().unwrap();
    assert_eq!((c.assured(), c.expires, c.packets), (false, before, [1, 1]));

    let mut fw = router6f();
    let mut f = frame6(LAN_MAC, H6, S6, 64, PROTO_UDP, &udp6(H6, S6, 5000, 6881, b"q"));
    let Verdict::Forward6 { len, .. } = run(&mut fw, 0, LAN, &mut f) else { panic!() };
    let before = fw.ct6.iter().next().unwrap().expires;
    let mut m = vec![1u8, 4, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(&f[ETH_HDR..len]);
    let c = wire::l4_checksum6(a6(S6), a6(H6), PROTO_ICMPV6, &m);
    wire::put16(&mut m, 2, c);
    let mut e = frame6(WAN_MAC, S6, H6, 64, PROTO_ICMPV6, &m);
    assert!(matches!(run(&mut fw, 1000, WAN, &mut e), Verdict::Forward6 { egress: LAN, .. }));
    let c = fw.ct6.iter().next().unwrap();
    assert_eq!((c.assured(), c.expires), (false, before));
}
