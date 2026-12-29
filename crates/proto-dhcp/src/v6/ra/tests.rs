use super::*;
use alloc::string::ToString;
use alloc::vec;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv6Packet, NdiscPrefixInfoFlags,
    NdiscRepr,
};

const MAC: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];
const ULA: Ipv6Addr = Ipv6Addr::new(0xfd12, 0x3456, 0x789a, 0, 0, 0, 0, 1);

fn cfg() -> RaConfig {
    RaConfig {
        mac: MAC,
        prefixes: vec![ULA],
        router_lifetime: 0,
        mtu: 1500,
        rdnss: vec![ULA],
        dnssl: vec!["home.arpa".to_string()],
    }
}

/// The RA's options after the 16-byte header: (type, body).
fn options(icmp: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut o = &icmp[16..];
    while o.len() >= 8 {
        let len = o[1] as usize * 8;
        assert!(len >= 8 && len <= o.len(), "option length");
        out.push((o[0], o[2..len].to_vec()));
        o = &o[len..];
    }
    assert!(o.is_empty());
    out
}

/// Parse the frame with smoltcp (checksum verified) and return the RA's
/// ICMPv6 bytes.
fn check(frame: &[u8], retired: bool) -> Vec<u8> {
    let eth = EthernetFrame::new_checked(frame).unwrap();
    assert_eq!(eth.dst_addr(), EthernetAddress([0x33, 0x33, 0, 0, 0, 1]));
    assert_eq!(eth.src_addr(), EthernetAddress(MAC));
    assert_eq!(eth.ethertype(), EthernetProtocol::Ipv6);
    let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
    assert_eq!(ip.hop_limit(), 255);
    assert_eq!(ip.src_addr(), "fe80::5054:ff:fe00:2".parse::<Ipv6Addr>().unwrap());
    assert_eq!(ip.dst_addr(), "ff02::1".parse::<Ipv6Addr>().unwrap());
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    let repr = Icmpv6Repr::parse(&ip.src_addr(), &ip.dst_addr(), &icmp, &ChecksumCapabilities::default()).unwrap();
    let Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert { router_lifetime, lladdr, mtu, prefix_info, flags, .. }) = repr else {
        panic!("not a router advertisement: {repr:?}");
    };
    assert_eq!(router_lifetime.total_millis(), 0);
    assert!(flags.is_empty());
    assert_eq!(lladdr.map(|l| l.as_bytes().to_vec()), Some(MAC.to_vec()));
    assert_eq!(mtu, Some(1500));
    let p = prefix_info.unwrap();
    assert_eq!(p.prefix_len, 64);
    assert!(p.flags.contains(NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF));
    assert_eq!(p.prefix, "fd12:3456:789a::".parse::<Ipv6Addr>().unwrap());
    let (valid, preferred) = if retired { (RETIRED_VALID_SECS, 0) } else { (VALID_SECS, PREFERRED_SECS) };
    assert_eq!(p.valid_lifetime.secs(), u64::from(valid));
    assert_eq!(p.preferred_lifetime.secs(), u64::from(preferred));
    ip.payload().to_vec()
}

#[test]
fn ra_carries_prefix_mtu_dns_and_search_domain() {
    let mut a = Advertiser::new(cfg(), 0, 7);
    let f = a.poll(0).unwrap();
    let icmp = check(&f, false);
    let opts = options(&icmp);
    let rdnss = opts.iter().find(|o| o.0 == OPT_RDNSS).unwrap();
    assert_eq!(u32::from_be_bytes(rdnss.1[2..6].try_into().unwrap()), DNS_SECS);
    assert_eq!(rdnss.1[6..22], ULA.octets());
    let dnssl = opts.iter().find(|o| o.0 == OPT_DNSSL).unwrap();
    assert_eq!(&dnssl.1[6..17], b"\x04home\x04arpa\x00");
    assert!(dnssl.1[17..].iter().all(|&b| b == 0), "padding");
}

#[test]
fn bad_search_domains_are_left_out() {
    let mut c = cfg();
    c.dnssl = vec!["".to_string(), "a..b".to_string(), "x".repeat(64)];
    c.rdnss.clear();
    let mut a = Advertiser::new(c, 0, 7);
    let icmp = check(&a.poll(0).unwrap(), false);
    let types: Vec<u8> = options(&icmp).iter().map(|o| o.0).collect();
    assert_eq!(types, vec![OPT_SLLA, OPT_MTU, OPT_PREFIX]);
}

#[test]
fn schedule_initial_then_slow() {
    let mut a = Advertiser::new(cfg(), 1_000, 99);
    assert_eq!(a.next_deadline(), Some(1_000));
    assert!(a.poll(999).is_none());
    let mut t = 1_000;
    let mut gaps = Vec::new();
    for _ in 0..6 {
        assert!(a.poll(t).is_some());
        let next = a.next_deadline().unwrap();
        gaps.push(next - t);
        t = next;
    }
    // Three initial RAs at most 16 s apart, then 200–600 s.
    assert!(gaps[..3].iter().all(|&g| g <= MAX_INITIAL_INTERVAL_MS), "{gaps:?}");
    assert!(gaps[3..].iter().all(|&g| (MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&g)), "{gaps:?}");
    assert_eq!(a.sent, 6);
}

#[test]
fn solicitations_are_answered_soon_but_not_more_than_every_3_s() {
    let mut a = Advertiser::new(cfg(), 0, 5);
    for _ in 0..4 {
        a.poll(a.next_deadline().unwrap()).unwrap();
    }
    let t = a.next_deadline().unwrap() - 100_000; // well inside a slow interval
    a.solicited(t);
    let at = a.next_deadline().unwrap();
    assert!((t..=t + MAX_RA_DELAY_MS).contains(&at), "{at} vs {t}");
    a.poll(at).unwrap();
    // A burst of solicitations right after: the next RA waits 3 s.
    for i in 0..10 {
        a.solicited(at + i * 10);
    }
    let next = a.next_deadline().unwrap();
    assert!(next >= at + MIN_DELAY_MS && next <= at + MIN_DELAY_MS + MAX_RA_DELAY_MS, "{next}");
    assert_eq!(a.solicits, 11);
}

#[test]
fn retire_deprecates_and_stops() {
    let mut a = Advertiser::new(cfg(), 0, 5);
    a.poll(0).unwrap();
    a.retire(10);
    let icmp = check(&a.poll(10).unwrap(), true);
    let rdnss = options(&icmp).into_iter().find(|o| o.0 == OPT_RDNSS).unwrap();
    assert_eq!(rdnss.1[2..6], [0, 0, 0, 0], "DNS server withdrawn");
    assert!(a.is_done());
    assert_eq!(a.next_deadline(), None);
    assert!(a.poll(1_000_000).is_none());
    a.solicited(2_000_000);
    assert!(a.poll(3_000_000).is_none());
}

#[test]
fn new_config_is_advertised_soon() {
    let mut a = Advertiser::new(cfg(), 0, 5);
    for _ in 0..5 {
        a.poll(a.next_deadline().unwrap()).unwrap();
    }
    let t = a.next_deadline().unwrap() - 150_000;
    let mut c = cfg();
    c.dnssl = vec!["guest.lan".to_string()];
    a.set_config(c.clone(), t);
    assert_eq!(a.next_deadline(), Some(t));
    a.set_config(c, t + 1); // the same again: nothing new
    assert_eq!(a.next_deadline(), Some(t));
}

#[test]
fn global_prefix_and_router_lifetime() {
    let gua: Ipv6Addr = "2001:db8:100::1".parse().unwrap();
    let mut c = cfg();
    c.prefixes.push(gua);
    c.router_lifetime = ROUTER_SECS;
    let mut a = Advertiser::new(c, 0, 7);
    let f = a.poll(0).unwrap();
    let eth = EthernetFrame::new_checked(&f[..]).unwrap();
    let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    let repr = Icmpv6Repr::parse(&ip.src_addr(), &ip.dst_addr(), &icmp, &ChecksumCapabilities::default()).unwrap();
    let Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert { router_lifetime, .. }) = repr else { panic!() };
    assert_eq!(router_lifetime.secs(), u64::from(ROUTER_SECS));
    let prefixes: Vec<Vec<u8>> = options(ip.payload()).into_iter().filter(|o| o.0 == OPT_PREFIX).map(|o| o.1[14..30].to_vec()).collect();
    assert_eq!(prefixes, vec![ULA.octets()[..8].iter().chain(&[0u8; 8]).copied().collect::<Vec<u8>>(), prefix64(gua).octets().to_vec()]);
    // The last RA: no longer a default router.
    a.retire(1);
    let f = a.poll(1).unwrap();
    let ip = Ipv6Packet::new_checked(&f[14..]).unwrap();
    assert_eq!(u16::from_be_bytes([ip.payload()[6], ip.payload()[7]]), 0);
}

#[test]
fn link_local_and_prefix() {
    assert_eq!(link_local([0x52, 0x54, 0, 0x12, 0x34, 0x56]), "fe80::5054:ff:fe12:3456".parse::<Ipv6Addr>().unwrap());
    assert_eq!(prefix64("fd12:3456:789a:1::1".parse().unwrap()), "fd12:3456:789a:1::".parse::<Ipv6Addr>().unwrap());
}

#[test]
fn a_prefix_that_leaves_is_deprecated_for_two_hours() {
    let gua: Ipv6Addr = "2001:db8:100::1".parse().unwrap();
    let new_gua: Ipv6Addr = "2001:db8:200::1".parse().unwrap();
    let mut c = cfg();
    c.prefixes.push(gua);
    let mut a = Advertiser::new(c.clone(), 0, 7);
    a.poll(0).unwrap();
    // The delegated prefix changes.
    c.prefixes[1] = new_gua;
    a.set_config(c.clone(), 1000);
    let t = a.next_deadline().unwrap();
    let f = a.poll(t).unwrap();
    let pio: Vec<(Vec<u8>, u32, u32)> = options(&f[54..])
        .into_iter()
        .filter(|o| o.0 == OPT_PREFIX)
        .map(|o| (o.1[14..30].to_vec(), u32::from_be_bytes(o.1[2..6].try_into().unwrap()), u32::from_be_bytes(o.1[6..10].try_into().unwrap())))
        .collect();
    let old = prefix64(gua).octets().to_vec();
    let new = prefix64(new_gua).octets().to_vec();
    assert!(pio.contains(&(new.clone(), VALID_SECS, PREFERRED_SECS)), "{pio:?}");
    assert!(pio.contains(&(old.clone(), RETIRED_VALID_SECS, 0)), "old one deprecated: {pio:?}");
    // Two hours on, it is gone.
    let later = 1000 + DEPRECATED_MS + 1;
    a.solicited(later);
    let f = a.poll(a.next_deadline().unwrap().max(later)).unwrap();
    assert!(!options(&f[54..]).iter().any(|o| o.0 == OPT_PREFIX && o.1[14..30] == old[..]));
    // Coming back ends the deprecation at once.
    c.prefixes[1] = gua;
    a.set_config(c.clone(), later + 1);
    c.prefixes[1] = new_gua;
    a.set_config(c, later + 2);
    c = cfg();
    c.prefixes.push(new_gua);
    a.set_config(c, later + 3);
}

#[test]
fn upstream_ra_is_parsed() {
    // The ISP's RA: built by our own advertiser, as a router would send it.
    let isp = RaConfig {
        mac: [2, 0, 0, 0, 0, 0x99],
        prefixes: vec!["2001:db8:ffff::".parse().unwrap()],
        router_lifetime: 1800,
        mtu: 1492,
        rdnss: vec!["2001:db8:ffff::53".parse().unwrap()],
        dnssl: vec![],
    };
    let f = Advertiser::new(isp, 0, 1).poll(0).unwrap();
    let r = parse_frame(&f).unwrap();
    assert_eq!(r.router, link_local([2, 0, 0, 0, 0, 0x99]));
    assert_eq!((r.lifetime_secs, r.managed, r.other, r.mtu), (1800, false, false, Some(1492)));
    assert_eq!(r.prefixes.len(), 1);
    let p = r.prefixes[0];
    assert_eq!((p.len, p.on_link, p.autonomous, p.valid_secs), (64, true, true, VALID_SECS));
    assert_eq!(r.rdnss, vec!["2001:db8:ffff::53".parse::<Ipv6Addr>().unwrap()]);
    // Broken checksum, another hop limit, a global source: not an RA to use.
    let mut bad = f.clone();
    bad[60] ^= 1;
    assert_eq!(parse_frame(&bad), None);
    let mut hop = f.clone();
    hop[21] = 64;
    assert_eq!(parse_frame(&hop), None);
    assert_eq!(parse_frame(&f[..50]), None);
}

/// The prefixes a frame advertises: (prefix, valid, preferred).
fn pios(f: &[u8]) -> Vec<(Ipv6Addr, u32, u32)> {
    let be = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
    let addr = |b: &[u8]| Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap());
    let all = options(&f[54..]).into_iter().filter(|o| o.0 == OPT_PREFIX);
    all.map(|(_, o)| (addr(&o[14..30]), be(&o[2..6]), be(&o[6..10]))).collect()
}

fn gua(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 1)
}

fn next(a: &mut Advertiser) -> (u64, Vec<(Ipv6Addr, u32, u32)>) {
    let t = a.next_deadline().unwrap();
    (t, pios(&a.poll(t).unwrap()))
}

#[test]
fn the_newest_dead_prefixes_are_announced() {
    let mut c = cfg();
    c.prefixes.push(gua(1));
    let mut a = Advertiser::new(c.clone(), 0, 7);
    a.poll(0).unwrap();
    for n in 2..=20 {
        c.prefixes[1] = gua(n);
        a.set_config(c.clone(), u64::from(n) * 1000);
    }
    let (_, p) = next(&mut a);
    let dead: Vec<Ipv6Addr> = p.iter().filter(|p| p.2 == 0).map(|p| p.0).collect();
    assert_eq!(dead, [19, 18, 17, 16].map(|n| prefix64(gua(n))));
}

#[test]
fn a_prefix_from_before_the_restart_is_deprecated() {
    let mut c = cfg();
    c.prefixes.push(gua(2));
    let mut a = Advertiser::new(c, 0, 7);
    a.poll(0).unwrap();
    a.deprecate(gua(1), 1000);
    let (t, p) = next(&mut a);
    assert!(p.contains(&(prefix64(gua(1)), RETIRED_VALID_SECS, 0)), "{p:?}");
    assert!(t <= MIN_DELAY_MS, "soon: {t}");
    // The one in use is never deprecated.
    a.deprecate(gua(2), 5000);
    let (_, p) = next(&mut a);
    assert!(p.contains(&(prefix64(gua(2)), VALID_SECS, PREFERRED_SECS)) && p.len() == 3, "{p:?}");
}

#[test]
fn a_delegated_prefix_is_not_advertised_for_longer_than_it_lasts() {
    let mut c = cfg();
    c.prefixes.push(gua(1));
    let mut a = Advertiser::new(c, 0, 7);
    let d = (Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 56);
    let of = |p: &[(Ipv6Addr, u32, u32)], g: Ipv6Addr| p.iter().find(|x| x.0 == prefix64(g)).map(|x| (x.1, x.2)).unwrap();
    a.set_lifetime(d, 1_800_000, 3_600_000, 0);
    let (_, p) = next(&mut a);
    assert_eq!(of(&p, gua(1)), (3600, 1800));
    assert_eq!(of(&p, ULA), (VALID_SECS, PREFERRED_SECS), "not the ISP's");
    // Counting down; and a renewal is announced at once.
    for _ in 0..3 {
        next(&mut a);
    }
    let (t, p) = next(&mut a);
    let left = |until: u64| ((until - t) / 1000) as u32;
    assert_eq!(of(&p, gua(1)), (left(3_600_000), left(1_800_000)));
    let now = t + 10_000;
    a.set_lifetime(d, now + 1_800_000, now + 3_600_000, now);
    let (t, p) = next(&mut a);
    assert_eq!((t, of(&p, gua(1))), (now, (3600, 1800)));
    // The ISP lets it run out: deprecated. Longer than ours: ours.
    a.set_lifetime(d, now, now + 7_200_000, now);
    let (t, p) = next(&mut a);
    assert_eq!(of(&p, gua(1)), (((now + 7_200_000 - t) / 1000) as u32, 0));
    a.set_lifetime(d, u64::MAX, u64::MAX, t);
    let (_, p) = next(&mut a);
    assert_eq!(of(&p, gua(1)), (VALID_SECS, PREFERRED_SECS));
}

#[test]
fn a_place_with_a_new_advertiser_gets_no_last_ra() {
    let with = |p: Vec<Ipv6Addr>| Advertiser::new(RaConfig { prefixes: p, ..cfg() }, 0, 1);
    let (mut same, mut other) = (with(vec![ULA, gua(2)]), with(vec![gua(9)]));
    let left = vec![(20, with(vec![ULA, gua(1)])), (30, with(vec![gua(3)]))];
    let last = hand_over(left, &mut [(20, &mut same), (40, &mut other)], 1000);
    // VLAN 30 has nobody any more: its hosts are told.
    assert_eq!(last.iter().map(|(p, a)| (*p, a.retiring)).collect::<Vec<_>>(), [(30, true)]);
    // VLAN 20: the new one goes on, only the prefix it has not is deprecated.
    let (_, p) = next(&mut same);
    assert_eq!(p.iter().map(|&(a, _, preferred)| (a, preferred > 0)).collect::<Vec<_>>(), [
        (prefix64(ULA), true),
        (prefix64(gua(2)), true),
        (prefix64(gua(1)), false)
    ]);
    assert_eq!(next(&mut other).1.len(), 1);
}
