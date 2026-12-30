extern crate std;
use super::*;
use std::format;

const H: i64 = 3600;
/// 2026-12-22 00:00 UTC.
const DAY: i64 = 1_797_897_600;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn owner(n: u8, name: &str) -> Owner {
    Owner { key: Key::Mac([2, 0, 0, 0, 0, n]), name: name.into(), network: "main".into() }
}
/// A book at `DAY` with "tv" at 10.0.0.2 / fd00::2 and "pc" at 10.0.0.3.
fn book() -> Book {
    let mut b = Book::new();
    b.tick(Some(DAY), 30);
    b.set_owners([(ip("10.0.0.2"), owner(2, "tv")), (ip("fd00::2"), owner(2, "tv")), (ip("10.0.0.3"), owner(3, "pc"))]);
    b
}
fn sums(b: &Book, r: Range, tz: i32) -> Vec<(u16, String, u64, u64)> {
    b.report(r, tz).cells.iter().map(|c| (c.step, label(b.device_info(c.device)), c.down, c.up)).collect()
}

#[test]
fn traffic_goes_to_the_device_whatever_its_address() {
    let mut b = book();
    b.add(ip("10.0.0.2"), 5000, 100);
    b.add(ip("fd00::2"), 7000, 0);
    b.add(ip("10.0.0.3"), 1, 1);
    b.add(ip("10.0.0.9"), 30, 0);
    assert_eq!(sums(&b, Range::Day, 0), [
        (23, "Other devices".into(), 30, 0),
        (23, "tv".into(), 12_000, 100),
        (23, "pc".into(), 1, 1),
    ]);
}

#[test]
fn hours_become_steps_in_the_viewers_days() {
    let mut b = book();
    let mut at = |t: i64, down| {
        b.tick(Some(t), 30);
        b.add(ip("10.0.0.3"), down, 0);
    };
    at(DAY, 1024); // 00:00 UTC
    at(DAY + 23 * H, 2048); // 23:00 UTC: tomorrow, an hour east
    let steps = |r, tz| b.report(r, tz).cells.iter().map(|c| (c.step, c.down)).collect::<Vec<_>>();
    assert_eq!(steps(Range::Day, 0), [(0, 1024), (23, 2048)]);
    assert_eq!(steps(Range::Week, 0), [(24, 1024), (27, 2048)]);
    assert_eq!(steps(Range::Week, 60), [(20, 1024), (24, 2048)]);
    assert_eq!(steps(Range::Month, 0), [(29, 3072)]);
    assert_eq!(steps(Range::Month, 60), [(28, 1024), (29, 2048)]);
    assert_eq!(b.report(Range::Month, 60).start, Some(DAY + 24 * H - 29 * 24 * H - 60 * 60));
    assert_eq!(b.report(Range::Day, 0).start, Some(DAY));
}

#[test]
fn before_the_clock_is_set_nothing_is_lost() {
    let mut b = Book::new();
    b.set_owners([(ip("10.0.0.3"), owner(3, ""))]);
    b.tick(None, 30);
    b.add(ip("10.0.0.3"), 5, 0);
    assert_eq!((b.report(Range::Day, 0).start, b.report(Range::Day, 0).cells.len()), (None, 1));
    b.tick(Some(DAY), 30);
    assert_eq!(sums(&b, Range::Day, 0), [(23, "02:00:00:00:00:03".into(), 5, 0)]);
}

#[test]
fn a_clock_set_back_drops_the_hours_to_come() {
    let mut b = book();
    for t in [0, 1, 1000] {
        b.tick(Some(DAY + t * H), 365);
        b.add(ip("10.0.0.3"), 1024, 0);
    }
    b.tick(Some(DAY + 2 * H), 365);
    assert_eq!(b.size(), (2, 2));
    b.tick(Some(DAY + 3 * H), 365);
    assert_eq!(b.size(), (3, 3));
    b.tick(Some(DAY + H), 365);
    assert_eq!(b.size(), (1, 1));
}

#[test]
fn old_hours_go_and_so_does_all_on_clear() {
    let mut b = book();
    for h in 0..100 {
        b.tick(Some(DAY + h * H), 2);
        b.add(ip("10.0.0.3"), 1, 0);
    }
    assert_eq!(b.size(), (48, 48));
    b.clear();
    assert_eq!(b.size(), (0, 0));
    assert!(b.report(Range::Month, 0).cells.is_empty());
}

#[test]
fn too_many_devices_share_one_and_slots_are_reused() {
    let mut b = Book::new();
    b.tick(Some(DAY), 1);
    let all = |from: u32, n: u32| {
        (from..from + n).map(|i| {
            let a = IpAddr::from(core::net::Ipv4Addr::from(0x0a00_0000 + i));
            (a, Owner { key: Key::Addr(a), name: format!("d{i}"), network: "main".into() })
        })
    };
    b.set_owners(all(0, 300));
    for (a, _) in all(0, 300) {
        b.add(a, 1, 0);
    }
    let c = b.report(Range::Day, 0).cells;
    assert_eq!(c.len(), MAX_DEVICES);
    assert_eq!((c[0].device, c[0].down), (OTHER, 300 - 255));
    // Days later their hours are gone: others take the slots.
    b.set_owners([]);
    b.tick(Some(DAY + 72 * H), 1);
    b.set_owners(all(1000, 1));
    b.add(all(1000, 1).next().unwrap().0, 1, 0);
    assert_eq!(sums(&b, Range::Day, 0), [(23, "d1000".into(), 1, 0)]);
}

#[test]
fn saved_and_restored() {
    let mut b = book();
    assert!(b.save().is_none(), "nothing counted");
    let peer = Owner { key: Key::Peer("phone".into()), name: "".into(), network: "wireguard".into() };
    b.add_owner(ip("10.99.0.2"), peer);
    b.add_owner(ip("2001:db8::7"), Owner { key: Key::Addr(ip("2001:db8::7")), ..owner(0, "") });
    for d in ["10.0.0.2", "10.99.0.2", "2001:db8::7", "10.9.9.9"] {
        b.add(ip(d), 4096, 1024);
    }
    assert!(!b.take_changed(), "an hour not over");
    b.tick(Some(DAY + H), 30);
    assert!(b.take_changed() && !b.take_changed());
    b.add(ip("10.0.0.2"), 1000, 0);
    let bytes = b.save().unwrap();

    // Back within the hour: it goes on.
    let mut r = Book::restore(&bytes).unwrap();
    assert_eq!(r.size(), (5, 2));
    r.set_owners([(ip("10.0.0.77"), owner(2, "tv"))]);
    r.tick(None, 30);
    r.add(ip("10.0.0.77"), 24, 0);
    r.tick(Some(DAY + H + 1800), 30);
    assert_eq!(r.size(), (4, 1));
    assert_eq!(&sums(&r, Range::Day, 0)[..4], &sums(&b, Range::Day, 0)[..4]);
    assert_eq!(&sums(&r, Range::Day, 0)[4..], [(23, "tv".into(), 1024 + 24, 0)]);
    // Back later: that hour is over.
    let mut r = Book::restore(&bytes).unwrap();
    r.tick(Some(DAY + 3 * H), 30);
    assert_eq!(r.size(), (5, 2));
    assert_eq!(r.save().unwrap(), bytes);
    // Long after: all of it too old, and that is a change to save.
    r.tick(Some(DAY + 1000 * H), 30);
    assert_eq!((r.size(), r.take_changed(), r.save()), ((0, 0), true, None));
}

#[test]
fn a_damaged_or_foreign_history_is_refused() {
    let mut b = book();
    b.add(ip("10.0.0.2"), 1, 1);
    let good = b.save().unwrap();
    assert!((0..good.len()).all(|n| Book::restore(&good[..n]).is_none()));
    assert!(Book::restore(&[&good[..], &[0]].concat()).is_none());
    // A row of a device that is not in its table.
    let mut bad = good.clone();
    bad[good.len() - 9] = 255;
    assert!(Book::restore(&bad).is_none());
}

#[test]
fn the_largest_history_fits() {
    let mut b = Book::new();
    b.tick(Some(DAY), 31);
    let long = "n".repeat(300);
    b.set_owners((0..255u8).map(|i| (IpAddr::from([10, 0, 0, i]), Owner { name: long.clone(), network: long.clone(), ..owner(i, "") })));
    // Every device in every hour: more than is kept.
    for h in 0..31 * 24 {
        b.tick(Some(DAY + h * H), 31);
        b.now.extend((0..=255).map(|d| (d, [1, 1])));
    }
    assert_eq!(b.size(), (MAX_ROWS / 256 * 256, MAX_ROWS / 256), "the finished ones");
    let bytes = b.save().unwrap();
    assert!(bytes.len() <= saved::MAX_BYTES, "{}", bytes.len());
    let r = Book::restore(&bytes).unwrap();
    assert_eq!(r.size().1, MAX_ROWS / 256 + 1);
    assert_eq!(r.save().unwrap(), bytes);
}

#[test]
fn a_clock_set_back_goes_on_with_the_hour_it_is_again() {
    let mut b = book();
    b.add(ip("10.0.0.3"), 5 << 20, 1024);
    // A little fast over the full hour, then set right.
    b.tick(Some(DAY + H), 30);
    b.add(ip("10.0.0.3"), 1024, 0);
    b.tick(Some(DAY + H - 1), 30);
    assert_eq!(sums(&b, Range::Day, 0), [(23, "pc".into(), (5 << 20) + 1024, 1024)]);
    assert_eq!(b.size(), (0, 0));
    b.tick(Some(DAY + H), 30);
    assert_eq!((b.size(), sums(&b, Range::Day, 0).len()), ((1, 1), 1), "once, not twice");
}

#[test]
fn a_device_known_on_two_networks_is_on_the_one_it_uses() {
    let on = |net: &str| Owner { network: net.into(), ..owner(2, "laptop") };
    let (main, guest) = (ip("10.0.0.2"), ip("10.0.9.2"));
    // The order of the config; the guest network's lease has not run out.
    let both = || [(main, on("main")), (guest, on("guest"))];
    let mut b = Book::new();
    b.tick(Some(DAY), 30);
    let net = |b: &Book| b.device_info(1).unwrap().network.clone();
    b.set_owners(both());
    for (from, want) in [(main, "main"), (guest, "guest"), (main, "main")] {
        b.add(from, 1000, 100);
        assert_eq!(net(&b), want);
        b.set_owners(both());
        assert_eq!(net(&b), want);
    }
    // What still arrives for the old address moves nothing.
    b.add(guest, 1000, 0);
    assert_eq!(net(&b), "main");
    // After a restart, before it sends anything.
    let mut r = Book::restore(&b.save().unwrap()).unwrap();
    r.set_owners(both());
    assert_eq!(net(&r), "main");
    // Known on another network only, or that one renamed: there.
    r.set_owners([(guest, on("visitors"))]);
    assert_eq!(net(&r), "visitors");
}
