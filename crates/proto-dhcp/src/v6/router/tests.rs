use super::*;
use alloc::vec;

fn ll(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n)
}

fn info(router: Ipv6Addr, lifetime_secs: u16) -> RouterInfo {
    RouterInfo { router, lifetime_secs, managed: false, other: false, mtu: None, prefixes: vec![], rdnss: vec![] }
}

/// An RA as an Ethernet frame.
fn frame(router: Ipv6Addr, lifetime: u16) -> Vec<u8> {
    let dst: Ipv6Addr = "ff02::1".parse().unwrap();
    let mut m = vec![134, 0, 0, 0, 64, 0];
    m.extend_from_slice(&lifetime.to_be_bytes());
    m.extend_from_slice(&[0; 8]);
    let mut sum: u32 = 58 + m.len() as u32;
    for part in [&router.octets()[..], &dst.octets()[..], &m[..]] {
        for w in part.chunks(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    m[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let mut f = vec![0u8; 12];
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
    f.extend_from_slice(&(m.len() as u16).to_be_bytes());
    f.extend_from_slice(&[58, 255]);
    f.extend_from_slice(&router.octets());
    f.extend_from_slice(&dst.octets());
    f.extend_from_slice(&m);
    f
}

/// The solicitations sent until `until`.
fn solicited(d: &mut Discovery, until: u64) -> Vec<u64> {
    let mut at = vec![];
    loop {
        let t = d.next_deadline();
        if t > until {
            return at;
        }
        if d.poll(t) {
            at.push(t);
        }
    }
}

#[test]
fn another_devices_lifetime_0_does_not_take_the_router_away() {
    let mut d = Discovery::new(0, 7);
    d.heard(0, &info(ll(1), 1800));
    d.heard(10, &info(ll(2), 0));
    assert_eq!(d.router(), Some(ll(1)));
    // The router's own does.
    d.heard(20, &info(ll(1), 0));
    assert_eq!(d.router(), None);
}

#[test]
fn a_second_router_waits_until_the_first_is_gone() {
    let mut d = Discovery::new(0, 7);
    d.heard(0, &info(ll(1), 1800));
    d.heard(10, &info(ll(2), 3600));
    d.heard(20, &info(ll(1), 1800));
    d.heard(30, &info(ll(2), 3600));
    assert_eq!(d.router(), Some(ll(1)));
    d.poll(1_801_000);
    assert_eq!(d.router(), Some(ll(2)));
}

#[test]
fn solicits_until_a_router_answers_ever_more_rarely() {
    let mut d = Discovery::new(0, 7);
    let at = solicited(&mut d, 24 * 3_600_000);
    assert!(at.iter().any(|&t| (100_000..400_000).contains(&t)), "nothing sent to a modem that needs minutes: {at:?}");
    assert!((20..60).contains(&at.len()), "{} solicitations in a day", at.len());
    assert!(at.windows(2).all(|w| w[1] - w[0] >= 3_600), "{at:?}");
    d.heard(24 * 3_600_000, &info(ll(1), 1800));
    assert_eq!(solicited(&mut d, 24 * 3_600_000 + 1_000_000), []);
}

#[test]
fn solicits_again_when_the_router_expires() {
    let mut d = Discovery::new(0, 7);
    assert_eq!(solicited(&mut d, 9_000).len(), 2);
    d.heard(9_000, &info(ll(1), 1800));
    let at = solicited(&mut d, 9_000 + 1_800_000 + 5_000);
    assert_eq!(at.first(), Some(&1_809_000));
}

#[test]
fn a_router_that_comes_and_goes_is_not_solicited_in_a_tight_loop() {
    let mut d = Discovery::new(0, 7);
    let mut n = 0;
    for t in 0..60_000 {
        if d.poll(t) {
            n += 1;
            d.heard(t, &info(ll(1), 1800));
            d.heard(t, &info(ll(1), 0));
        }
    }
    assert!(n <= 16, "{n} in a minute");
}

#[test]
fn solicits_when_the_link_comes_back_and_takes_the_router_that_answers() {
    let mut d = Discovery::new(0, 7);
    d.poll(0);
    d.heard(100, &info(ll(1), 1800));
    d.link_up(60_000);
    assert_eq!(d.router(), Some(ll(1)), "kept until another one answers");
    assert!(d.poll(60_000));
    d.heard(60_100, &info(ll(2), 1800));
    assert_eq!(d.router(), Some(ll(2)));
    d.heard(60_200, &info(ll(1), 1800));
    assert_eq!(d.router(), Some(ll(2)), "no flapping");
}

#[test]
fn the_routers_mtu() {
    let mut d = Discovery::new(0, 7);
    d.heard(0, &RouterInfo { mtu: Some(1480), ..info(ll(1), 1800) });
    d.heard(1, &RouterInfo { mtu: Some(1300), ..info(ll(2), 1800) });
    assert_eq!(d.mtu(), Some(1480));
    // Not named this time: as before (RFC 4861 §6.3.4). Below IPv6's
    // minimum: ignored.
    d.heard(2, &info(ll(1), 1800));
    d.heard(3, &RouterInfo { mtu: Some(1000), ..info(ll(1), 1800) });
    assert_eq!(d.mtu(), Some(1480));
}

#[test]
fn every_router_of_a_round_is_heard() {
    let mut h = Heard::default();
    h.push(&frame(ll(1), 1800));
    h.push(&frame(ll(2), 0));
    let mut bad = frame(ll(3), 1800);
    bad[60] ^= 1;
    h.push(&bad);
    let got: Vec<_> = h.take().iter().map(|r| (r.router, r.lifetime_secs)).collect();
    assert_eq!(got, [(ll(1), 1800), (ll(2), 0)]);
    assert!(h.take().is_empty());
    // The newest of a router counts; a flood is bounded.
    for i in 0..1000 {
        h.push(&frame(ll(1 + i % 100), 100 + i));
    }
    let got = h.take();
    assert!(got.len() <= 8);
    assert_eq!((got[0].router, got[0].lifetime_secs), (ll(1), 1000));
}
