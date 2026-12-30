use crate::packet::{self, Reject};
use crate::*;

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
/// 2026-11-14T12:00:00Z in Unix ns.
const UNIX_NOW: i64 = 1_794_916_800 * 1_000_000_000;

/// Different numbers, and not one from the other.
fn rand() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    let mut x = N.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^ (x >> 27)
}

fn answer(req: &Request<u8>, unix_at_mono0: i64, sent: u64, one_way: u64, stratum: u8) -> [u8; 48] {
    let t2 = unix_at_mono0 + (sent + one_way) as i64;
    packet::reply(&req.data, stratum, t2, t2 + 1000)
}

#[test]
fn request_layout() {
    let r = packet::request(0x0102_0304_0506_0708);
    assert_eq!(r.len(), 48);
    assert_eq!(r[0], 0x23); // LI 0, VN 4, mode 3
    assert_eq!(&r[40..48], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(r[1..40].iter().all(|&b| b == 0));
}

#[test]
fn timestamp_round_trip_and_eras() {
    for ns in [UNIX_NOW, UNIX_NOW + 123_456_789, 2_085_978_496 * S as i64 + 5, 4_000_000_000 * S as i64] {
        let back = packet::ntp_to_unix_ns(packet::unix_ns_to_ntp(ns));
        assert!((back - ns).abs() <= 1, "{ns} -> {back}");
    }
    // NTP era 0 ends 2036-02-07T06:28:16Z = Unix 2_085_978_496.
    let wrap = 2_085_978_496i64 * S as i64;
    assert_eq!(packet::unix_ns_to_ntp(wrap) >> 32, 0);
    assert_eq!(packet::ntp_to_unix_ns(0), wrap);
    // A plain era-0 timestamp from 2026.
    let t = (packet::UNIX_EPOCH_NTP + 1_794_916_800) << 32;
    assert_eq!(packet::ntp_to_unix_ns(t), UNIX_NOW);
}

#[test]
fn reply_checks() {
    let req = packet::request(77);
    let good = packet::reply(&req, 2, UNIX_NOW, UNIX_NOW + 5);
    let r = packet::parse_reply(&good, 77).unwrap();
    assert_eq!((r.stratum, r.leap), (2, 0));
    assert!((r.receive - UNIX_NOW).abs() <= 1);

    assert_eq!(packet::parse_reply(&good[..47], 77), Err(Reject::Short));
    assert_eq!(packet::parse_reply(&good, 78), Err(Reject::Origin));
    let edit = |f: &dyn Fn(&mut [u8; 48])| {
        let mut p = good;
        f(&mut p);
        packet::parse_reply(&p, 77)
    };
    assert_eq!(edit(&|p| p[0] = (4 << 3) | 3), Err(Reject::Mode));
    assert_eq!(edit(&|p| p[0] = (2 << 3) | 4), Err(Reject::Version));
    assert!(edit(&|p| p[0] = (3 << 3) | 4).is_ok()); // NTPv3 servers are fine
    assert_eq!(
        edit(&|p| {
            p[1] = 0;
            p[12..16].copy_from_slice(b"RATE");
        }),
        Err(Reject::Kiss(*b"RATE"))
    );
    assert_eq!(edit(&|p| p[1] = 16), Err(Reject::Stratum));
    assert_eq!(edit(&|p| p[0] |= 3 << 6), Err(Reject::Unsynchronised));
    assert_eq!(edit(&|p| p[40..48].fill(0)), Err(Reject::NoTime));
    assert_eq!(edit(&|p| p[32..40].fill(0)), Err(Reject::NoTime));
}

#[test]
fn offset_and_delay() {
    // Client clock: mono. Server: unix = mono + 1000 s. 10 ms each way,
    // server holds the request 1 ms.
    let off = 1000 * S as i64;
    let t1 = 5 * S;
    let t2 = off + (t1 + 10 * MS) as i64;
    let t3 = t2 + MS as i64;
    let t4 = t1 + 21 * MS;
    let s = Sample::from_times(t1, t2, t3, t4, 1);
    assert_eq!(s.offset, off);
    assert_eq!(s.delay, 20 * MS);
    // Asymmetric path: the error is half the asymmetry.
    let t2 = off + (t1 + 30 * MS) as i64;
    let s = Sample::from_times(t1, t2, t2, t1 + 40 * MS, 1);
    assert_eq!(s.offset, off + 10 * MS as i64);
}

/// Drive the client: each request is answered by `respond` (or lost),
/// replies arrive `rtt` later. Returns the updates applied.
fn run(
    c: &mut Client<u8>,
    from: u64,
    until: u64,
    mut respond: impl FnMut(&Request<u8>, u64) -> Option<(u64, [u8; 48])>,
) -> Vec<(u64, Sample)> {
    let mut now = from;
    let mut updates = Vec::new();
    let mut inflight: Option<(u64, u8, [u8; 48])> = None;
    while now < until {
        if let Some((at, server, data)) = inflight
            && at <= now
        {
            c.handle(server, &data, now);
            inflight = None;
        }
        while let Some(req) = c.poll(now) {
            if let Some((delay, data)) = respond(&req, now) {
                inflight = Some((now + delay, req.server, data));
            }
        }
        if let Some(u) = c.take_update() {
            updates.push((now, u));
        }
        now += 10 * MS;
    }
    updates
}

#[test]
fn burst_takes_lowest_delay_then_backs_off() {
    let off = UNIX_NOW;
    let mut c = Client::new(rand);
    c.set_servers(&[9]);
    let mut n = 0;
    let delays = [80 * MS, 20 * MS, 60 * MS, 40 * MS];
    let mut times = Vec::new();
    let ups = run(&mut c, 0, 4000 * S, |req, now| {
        let d = delays.get(n).copied().unwrap_or(20 * MS);
        n += 1;
        times.push(now);
        Some((d, answer(req, off, now, d / 2, 2)))
    });
    // The burst: 4 requests 2 s apart, then one update from the 20 ms sample.
    assert_eq!(&times[..4], &[0, 2 * S, 4 * S, 6 * S]);
    let (at, first) = ups[0];
    assert!(first.delay.abs_diff(20 * MS) < 10_000);
    assert!((first.offset - off).abs() < MS as i64);
    assert!((6 * S..7 * S).contains(&at));
    // Then 64, 128, 256, 512, 1024, 1024 s apart.
    let gaps: Vec<u64> = times[4..].windows(2).map(|w| (w[1] - w[0]) / S).collect();
    assert_eq!(&gaps[..5], &[128, 256, 512, 1024, 1024]);
    assert_eq!((times[4] - times[3]) / S, 64);
    assert!(c.status().synced.is_some());
    assert_eq!(c.status().server, Some(9));
}

#[test]
fn timeouts_rotate_servers_and_retry_later() {
    let mut c = Client::new(rand);
    c.set_servers(&[1, 2]);
    let mut asked = Vec::new();
    let ups = run(&mut c, 0, 60 * S, |req, now| {
        asked.push((now / MS, req.server));
        // Server 1 never answers; server 2 does.
        (req.server == 2).then(|| (10 * MS, answer(req, UNIX_NOW, now, 5 * MS, 1)))
    });
    // Two losses (3 s timeout each) on server 1, then server 2.
    assert_eq!(asked[0], (0, 1));
    assert_eq!(asked[1], (3000, 1));
    assert_eq!(asked[2].1, 2);
    assert_eq!(c.status().lost, 2);
    assert!(!ups.is_empty());
    assert_eq!(c.status().server, Some(2));
}

#[test]
fn nobody_answers_backs_off() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let mut times = Vec::new();
    let ups = run(&mut c, 0, 400 * S, |_, now| {
        times.push(now / S);
        None
    });
    assert!(ups.is_empty());
    // Burst of 4 (each lost after 3 s), then waits of 8, 16, 32, 64, 64 s.
    let firsts: Vec<u64> = times.chunks(4).map(|c| c[0]).collect();
    let gaps: Vec<u64> = firsts.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps[0], 12 + 8);
    assert_eq!(gaps[1], 12 + 16);
    assert_eq!(gaps[2], 12 + 32);
    assert_eq!(gaps[3], 12 + 64);
    assert_eq!(gaps[4], 12 + 64);
    assert!(c.status().synced.is_none());
}

#[test]
fn spoofed_and_rejected_replies() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let req = c.poll(0).unwrap();
    // From the wrong host, or with the wrong cookie: ignored, still pending.
    c.handle(2, &answer(&req, UNIX_NOW, 0, MS, 1), MS);
    let mut other = req.clone();
    other.data[47] ^= 0xff;
    c.handle(1, &answer(&other, UNIX_NOW, 0, MS, 1), MS);
    assert_eq!(c.next_deadline(), Some(TIMEOUT));
    // Unsynchronised server: rejected, counted, not applied.
    c.handle(1, &answer(&req, UNIX_NOW, 0, MS, 16), 2 * MS);
    assert_eq!(c.status().rejected, 1);
    assert_eq!(c.take_update(), None);
    assert_eq!(c.next_deadline(), Some(2 * S));
}

#[test]
fn jump_starts_a_new_burst() {
    let mut off = UNIX_NOW;
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let mut count = 0;
    let ups = run(&mut c, 0, 600 * S, |req, now| {
        count += 1;
        if count == 6 {
            off += 5 * S as i64; // the server's clock jumps
        }
        Some((10 * MS, answer(req, off, now, 5 * MS, 1)))
    });
    // First burst → update; one steady sample agrees → update; the jump
    // triggers a burst whose result is the new offset.
    let last = ups.last().unwrap().1;
    assert!((last.offset - (UNIX_NOW + 5 * S as i64)).abs() < MS as i64);
    assert!(ups.len() >= 3);
}

#[test]
fn server_list_changes() {
    let mut c: Client<u8> = Client::new(rand);
    assert_eq!(c.poll(0), None);
    assert_eq!(c.next_deadline(), None);
    c.set_servers(&[1, 2]);
    let r = c.poll(0).unwrap();
    assert_eq!(r.server, 1);
    // Server 1 removed while asked: the request is dropped, 2 is next.
    c.set_servers(&[2]);
    c.handle(1, &answer(&r, UNIX_NOW, 0, MS, 1), MS);
    assert_eq!(c.status().received, 0);
    assert_eq!(c.poll(2 * S).unwrap().server, 2);
}

/// A server whose clock is `unix = UNIX_NOW + mono · (1 + ppb / 10⁹)`
/// seen from our counter (our counter runs `ppb` slow), with one-way
/// delays `out` and `back`.
fn drift_reply(req: &Request<u8>, sent: u64, ppb: i64, out: u64) -> [u8; 48] {
    let t = sent + out;
    let t2 = true_unix(t, ppb);
    packet::reply(&req.data, 1, t2, t2 + 1000)
}

fn true_unix(mono: u64, ppb: i64) -> i64 {
    UNIX_NOW + mono as i64 + (i128::from(mono) * i128::from(ppb) / 1_000_000_000) as i64
}

/// Drive the client against a drifting server; check at every tick that
/// the served time never goes back. Returns the client.
fn drift_run(ppb: i64, hours: u64, mut delay: impl FnMut(u32) -> (u64, u64)) -> (Client<u8>, i64) {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let (mut now, mut n, mut last, mut worst_late) = (0u64, 0u32, i64::MIN, 0i64);
    let mut inflight: Option<(u64, [u8; 48])> = None;
    while now < hours * 3600 * S {
        if let Some((at, data)) = inflight
            && at <= now
        {
            c.handle(1, &data, now);
            inflight = None;
        }
        while let Some(req) = c.poll(now) {
            let (out, back) = delay(n);
            n += 1;
            inflight = Some((now + out + back, drift_reply(&req, now, ppb, out)));
        }
        let _ = c.take_update();
        if let Some(k) = c.clock() {
            let t = k.unix_at(now);
            assert!(t >= last, "time went back at {now}: {last} -> {t}");
            last = t;
            if now > (hours - 1) * 3600 * S {
                worst_late = worst_late.max((t - true_unix(now, ppb)).abs());
            }
        }
        // Replies arrive at their exact time, not on the next tick.
        now = inflight.map_or(now + 100 * MS, |(at, _)| at.clamp(now + 1, now + 100 * MS));
    }
    (c, worst_late)
}

#[test]
fn rate_error_is_learned_without_steps() {
    for ppb in [200_000, -300_000, 30_000, 0] {
        // 5 ms each way, a little jitter on the way out.
        let (c, worst) = drift_run(ppb, 6, |n| (5 * MS + u64::from(n % 5) * 100_000, 5 * MS));
        let st = c.status();
        assert!((st.freq_ppb - ppb).abs() < 2_000, "{ppb}: freq {}", st.freq_ppb);
        assert_eq!(st.steps, 1, "{ppb}: only the first sync steps");
        // Without the fit 200 ppm × 1024 s = 205 ms looked like a jump.
        assert_eq!(st.interval, MAX_INTERVAL, "{ppb}");
        assert!(worst < 2 * MS as i64, "{ppb}: last hour {worst} ns off");
    }
}

/// A synced client (its counter 200 ppm off, known) moved to server 2 as
/// the kernel does for a new config; that server is `off` ns ahead.
fn moved(off: i64) {
    const PPB: i64 = 200_000;
    let (mut c, _) = drift_run(PPB, 6, |_| (5 * MS, 5 * MS));
    let now = 6 * 3600 * S;
    let (freq, clock) = (c.status().freq_ppb, c.clock().unwrap());
    c.set_servers(&[]);
    c.restart(now);
    assert_eq!((c.poll(now), c.next_deadline()), (None, None), "nobody to ask yet");
    c.set_servers(&[2]);
    assert_eq!(c.servers(), [2]);
    // Unsynced, but the time goes on as it was.
    let st = c.status();
    assert_eq!((st.synced, st.server, st.correction), (None, None, None));
    assert_eq!((c.clock(), st.freq_ppb, st.steps), (Some(clock), freq, 1));
    // A burst at once, not after the interval it had backed off to.
    let mut asked = Vec::new();
    run(&mut c, now, now + 10 * S, |req, t| {
        assert_eq!(req.server, 2);
        asked.push((t - now) / S);
        let t2 = true_unix(t + 5 * MS, PPB) + off;
        Some((10 * MS, packet::reply(&req.data, 1, t2, t2 + 1000)))
    });
    assert_eq!(asked, [0, 2, 4, 6]);
    let st = c.status();
    assert_eq!((st.server, st.interval), (Some(2), MIN_INTERVAL));
    assert!((st.freq_ppb - freq).abs() < 10, "the rate is kept: {} -> {}", freq, st.freq_ppb);
    let big = off.unsigned_abs() > STEP_THRESHOLD;
    assert_eq!(st.steps, if big { 2 } else { 1 });
    assert_eq!(matches!(st.correction, Some(Correction::Slew(_))), !big, "{:?}", st.correction);
    let late = now + 60 * S;
    let err = c.clock().unwrap().unix_at(late) - true_unix(late, PPB) - off;
    assert!(err.abs() < 2 * MS as i64, "{err} ns off the new server");
}

#[test]
fn restart_with_a_new_server_keeps_the_clock_and_its_rate() {
    moved(0);
    moved(20 * MS as i64);
}

#[test]
fn restart_with_a_server_far_off_steps() {
    moved(3 * S as i64);
}

#[test]
fn small_differences_slew_large_ones_step() {
    use crate::discipline::{Discipline, MAX_SLEW_PPB};
    let sample = |at: u64, offset: i64| Sample { offset, delay: 10 * MS, stratum: 1, at, leap: 0, root_delay: 0, root_dispersion: 0 };
    let mut d = Discipline::new();
    assert_eq!(d.add(&sample(S, UNIX_NOW), S), Correction::Step(0));
    // 40 ms later than expected at 64 s: slewed, continuous at `now`.
    let before = d.clock().unwrap().unix_at(65 * S);
    let Correction::Slew(by) = d.add(&sample(64 * S, UNIX_NOW + 40 * MS as i64), 65 * S) else { panic!() };
    let k = d.clock().unwrap();
    assert_eq!(k.unix_at(65 * S), before);
    assert!(by > 0 && by.unsigned_abs() < 50 * MS);
    // Done at MAX_SLEW_PPB, then on the fitted line.
    let end = 65 * S + by.unsigned_abs() * 1_000_000_000 / MAX_SLEW_PPB as u64;
    assert!(k.slew_until.abs_diff(end) < MS && k.rate_ppb > MAX_SLEW_PPB);
    let line = |mono: u64| d.predict(mono).unwrap() + mono as i64;
    assert!((k.unix_at(end + 100 * S) - line(end + 100 * S)).abs() < 1000);
    // 1 s off: a step, and the history starts over.
    assert!(matches!(d.add(&sample(200 * S, UNIX_NOW + S as i64), 200 * S), Correction::Step(_)));
    assert_eq!(d.steps(), 2);
    assert!((d.clock().unwrap().unix_at(200 * S) - (UNIX_NOW + S as i64 + 200 * S as i64)).abs() < 1000);
}

#[test]
fn slow_samples_are_skipped_a_few_times() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    // Burst at 10 ms; then every steady reply takes 100 ms, 40 ms of it
    // more on the way out than back (a loaded line).
    let mut n = 0;
    run(&mut c, 0, 3000 * S, |req, now| {
        n += 1;
        let (out, back) = if n <= BURST as usize { (5 * MS, 5 * MS) } else { (70 * MS, 30 * MS) };
        Some((out + back, answer(req, UNIX_NOW, now, out, 1)))
    });
    let st = c.status();
    // MAX_SKIPPED in a row skipped, then accepted (the path got slower):
    // its delay is the new floor, so the rest are accepted.
    assert_eq!(st.skipped, u64::from(MAX_SKIPPED));
    assert!(st.received > u64::from(BURST + MAX_SKIPPED));
}

#[test]
fn server_answers_clients_and_our_client_accepts_it() {
    use crate::server::{self, Source};
    // Our upstream: stratum 2, 3 ms root delay, 1 ms root dispersion,
    // reached in 10 ms; our clock = UNIX_NOW + mono.
    let s = Sample { offset: UNIX_NOW, delay: 10 * MS, stratum: 2, at: 100 * S, leap: 0, root_delay: 3 * MS, root_dispersion: MS };
    let clock = Clock { at: 0, unix: UNIX_NOW, rate_ppb: 0, slew_until: 0, freq_ppb: 0 };
    let src = Source::new(&s, &clock, server::ref_id(core::net::IpAddr::V4(core::net::Ipv4Addr::new(192, 0, 2, 1))), 1100 * S);
    assert_eq!((src.stratum, src.ref_id), (3, [192, 0, 2, 1]));
    assert_eq!(src.root_delay, 13 * MS);
    // 1 ms + precision + 15 ppm × 1000 s = 1 + 0.001 + 15 ms.
    assert!(src.root_dispersion.abs_diff(16 * MS) < 10_000, "{}", src.root_dispersion);

    // A LAN client whose clock is 2 s behind asks us; 1 ms each way.
    let req = packet::request(0x1234);
    let (rx, tx) = (UNIX_NOW + 2000 * S as i64, UNIX_NOW + 2000 * S as i64 + 50_000);
    let rep = server::answer(&req, &src, rx, tx).unwrap();
    let r = packet::parse_reply(&rep, 0x1234).expect("our client takes our reply");
    assert_eq!((r.stratum, r.leap), (3, 0));
    assert!(r.root_delay.abs_diff(13 * MS) < 20_000 && r.root_dispersion.abs_diff(16 * MS) < 20_000, "16.16 fixed point");
    let client_sent = 2000 * S - 2 * S - MS;
    let smp = Sample::from_times(client_sent, r.receive, r.transmit, client_sent + 2 * MS + 50_000, r.stratum);
    assert!((smp.offset - (UNIX_NOW + 2 * S as i64)).abs() < 1000, "{}", smp.offset - UNIX_NOW);
    assert_eq!(rep[2], req[2]);
    assert_eq!(rep[0] >> 3 & 7, 4);
    // NTPv3 clients get v3.
    let mut v3 = req;
    v3[0] = (3 << 3) | 3;
    assert_eq!(server::answer(&v3, &src, rx, tx).unwrap()[0], (3 << 3) | 4);
}

#[test]
fn server_ignores_what_is_not_a_client_request() {
    use crate::server::{self, Source};
    let s = Sample { offset: UNIX_NOW, delay: MS, stratum: 1, at: 0, leap: 0, root_delay: 0, root_dispersion: 0 };
    let clock = Clock { at: 0, unix: UNIX_NOW, rate_ppb: 0, slew_until: 0, freq_ppb: 0 };
    let src = Source::new(&s, &clock, [1, 2, 3, 4], S);
    let req = packet::request(9);
    let ask = |b: &[u8]| server::answer(b, &src, UNIX_NOW, UNIX_NOW);
    assert!(ask(&req).is_some());
    assert!(ask(&req[..47]).is_none(), "short");
    for (mode, vn) in [(4, 4), (6, 2), (7, 2), (1, 4), (3, 0), (3, 5)] {
        let mut b = req;
        b[0] = (vn << 3) | mode;
        assert!(ask(&b).is_none(), "mode {mode} version {vn}");
    }
    // Extension fields or a MAC: answered with 48 bytes (never larger).
    let mut long = req.to_vec();
    long.extend_from_slice(&[0; 72]);
    assert_eq!(ask(&long).unwrap().len(), packet::LEN);
}

#[test]
fn server_says_unsynchronised_after_max_age() {
    use crate::server::{self, MAX_AGE, Source};
    let s = Sample { offset: UNIX_NOW, delay: MS, stratum: 1, at: 0, leap: 0, root_delay: 0, root_dispersion: 0 };
    let clock = Clock { at: 0, unix: UNIX_NOW, rate_ppb: 0, slew_until: 0, freq_ppb: 0 };
    assert_eq!(Source::new(&s, &clock, [1; 4], MAX_AGE).stratum, 2);
    let old = Source::new(&s, &clock, [1; 4], MAX_AGE + 1);
    assert_eq!((old.leap, old.stratum, old.ref_id), (3, 16, *b"INIT"));
    let rep = server::answer(&packet::request(5), &old, UNIX_NOW, UNIX_NOW).unwrap();
    assert_eq!(packet::parse_reply(&rep, 5), Err(Reject::Stratum));
    // A stratum 15 upstream would make us 16: unsynchronised too.
    let deep = Sample { stratum: 15, ..s };
    assert_eq!(Source::new(&deep, &clock, [1; 4], S).stratum, 16);
    // IPv6 upstreams: MD5's first 4 bytes, not the address.
    let v6 = server::ref_id("2001:db8::1".parse().unwrap());
    assert_ne!(v6, [0x20, 0x01, 0x0d, 0xb8]);
}

#[test]
fn rtc_source_until_its_dispersion_is_too_large() {
    use crate::server::{RTC_CHECKED_NS, Source};
    let checked = UNIX_NOW;
    let s = Source::from_rtc(checked, 2, false, checked + 3600 * S as i64).unwrap();
    assert_eq!((s.stratum, s.ref_id, s.leap, s.reference), (4, *b"LOCL", 0, checked));
    // 101 ms + 50 ppm × 1 h = 281 ms.
    assert_eq!(s.root_dispersion, RTC_CHECKED_NS + 180 * MS);
    assert!(Source::from_rtc(checked, 2, false, checked + 17_900 * S as i64).is_some(), "101 ms + 50 ppm × 17 980 s = 1 s");
    assert!(Source::from_rtc(checked, 2, false, checked + 18_000 * S as i64).is_none(), "past 1 s");
    assert!(Source::from_rtc(checked, 2, false, checked - S as i64).is_none(), "the RTC went back");
    assert!(Source::from_rtc(checked, 14, false, checked).is_none(), "stratum 16");
    // A clock right to the nearest second only says so.
    let coarse = Source::from_rtc(checked, 2, true, checked).unwrap();
    assert!(coarse.root_dispersion > 550 * MS);
    // Our client takes the reply.
    let rep = crate::server::answer(&packet::request(3), &s, UNIX_NOW, UNIX_NOW).unwrap();
    assert_eq!(packet::parse_reply(&rep, 3).unwrap().stratum, 4);
}

/// A kiss-o'-death with `code`.
fn kiss(req: &Request<u8>, code: &[u8; 4]) -> [u8; 48] {
    let mut p = packet::reply(&req.data, 0, UNIX_NOW, UNIX_NOW);
    p[12..16].copy_from_slice(code);
    p
}

/// `unix = UNIX_NOW + mono`, 5 ms each way.
fn good(req: &Request<u8>, now: u64) -> Option<(u64, [u8; 48])> {
    Some((10 * MS, answer(req, UNIX_NOW, now, 5 * MS, 1)))
}

#[test]
fn asked_to_slow_down_it_does() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let mut n = 0;
    run(&mut c, 0, 3 * 3600 * S, |req, _| {
        n += 1;
        Some((10 * MS, kiss(req, b"RATE")))
    });
    // 64, 128, … 1024 s apart, not four requests every 72 s (600 of them).
    assert!((5..=20).contains(&n), "{n} requests in 3 h");
    // It answers again: synced.
    run(&mut c, 3 * 3600 * S, 4 * 3600 * S, good);
    assert!(c.status().synced.is_some());
}

#[test]
fn a_server_that_refuses_is_left_alone() {
    for code in [b"DENY", b"RSTR"] {
        let mut c = Client::new(rand);
        c.set_servers(&[1]);
        let mut n = 0;
        run(&mut c, 0, 3 * 3600 * S, |req, _| {
            n += 1;
            Some((10 * MS, kiss(req, code)))
        });
        assert_eq!(n, 1, "requests in 3 h");
        // Another address: asked at once.
        c.set_servers(&[2]);
        run(&mut c, 3 * 3600 * S, 3 * 3600 * S + 10 * S, good);
        assert_eq!(c.status().server, Some(2));
        // With a second server the first refusal costs nothing.
        let mut c = Client::new(rand);
        c.set_servers(&[1, 2]);
        let mut to_1 = 0;
        run(&mut c, 0, 3600 * S, |req, now| {
            if req.server == 1 {
                to_1 += 1;
                return Some((10 * MS, kiss(req, code)));
            }
            good(req, now)
        });
        assert_eq!((c.status().server, to_1), (Some(2), 1));
    }
}

#[test]
fn a_loaded_line_does_not_step_the_clock() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    // 10 ms, but for two minutes 400 ms more on the way back.
    let ups = run(&mut c, 0, 3600 * S, |req, now| {
        let back = if (60 * S..180 * S).contains(&now) { 405 * MS } else { 5 * MS };
        Some((5 * MS + back, answer(req, UNIX_NOW, now, 5 * MS, 1)))
    });
    assert!(ups.iter().all(|(_, s)| (s.offset - UNIX_NOW).unsigned_abs() < 2 * MS), "{ups:?}");
    assert_eq!(c.status().steps, 1);
    assert!(c.status().skipped > 0, "it met the load");
    // It lasts: believed after a while (the path is slower now).
    run(&mut c, 3600 * S, 5 * 3600 * S, |req, now| Some((410 * MS, answer(req, UNIX_NOW, now, 5 * MS, 1))));
    assert!(c.status().synced.unwrap().delay > 400 * MS);
}

#[test]
fn impossible_times_are_refused() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let mut n = 0;
    let ups = run(&mut c, 0, 20 * S, |req, now| {
        n += 1;
        let rx = UNIX_NOW + (now + 5 * MS) as i64;
        Some((10 * MS, match n {
            // The server's clock was set 2 s ahead between the two.
            1 => packet::reply(&req.data, 1, rx, rx + 2 * S as i64),
            // … and back.
            2 => packet::reply(&req.data, 1, rx, rx - 2 * S as i64),
            _ => packet::reply(&req.data, 1, rx, rx + 1000),
        }))
    });
    assert_eq!(ups.len(), 1);
    assert!((ups[0].1.offset - UNIX_NOW).unsigned_abs() < MS, "{} ms off", (ups[0].1.offset - UNIX_NOW) / MS as i64);
    assert_eq!(c.status().rejected, 2);
}

#[test]
fn a_server_unsure_of_its_time_is_refused() {
    let req = packet::request(77);
    let with = |delay_ms: u64, dispersion_ms: u64| {
        let mut p = packet::reply(&req, 3, UNIX_NOW, UNIX_NOW + 5);
        p[4..8].copy_from_slice(&packet::ns_to_short(delay_ms * MS).to_be_bytes());
        p[8..12].copy_from_slice(&packet::ns_to_short(dispersion_ms * MS).to_be_bytes());
        packet::parse_reply(&p, 77)
    };
    assert!(with(0, 10_000).is_err());
    assert!(with(4_000, 0).is_err());
    assert!(with(200, 1_000).is_ok(), "a far one, or a LeatOS holding its RTC's time");
    // The healthy second server is asked instead.
    let mut c = Client::new(rand);
    c.set_servers(&[1, 2]);
    run(&mut c, 0, 60 * S, |req, now| {
        let mut p = answer(req, UNIX_NOW, now, 5 * MS, 3);
        if req.server == 1 {
            p[8..12].copy_from_slice(&packet::ns_to_short(10 * S).to_be_bytes());
        }
        Some((10 * MS, p))
    });
    assert_eq!(c.status().server, Some(2));
}

#[test]
fn a_sample_from_before_an_outage_is_not_used() {
    const PPB: i64 = 50_000;
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    // One answer (8 ms), then the WAN is gone for 10 hours.
    let r = c.poll(0).unwrap();
    c.handle(1, &drift_reply(&r, 0, PPB, 4 * MS), 8 * MS);
    c.set_servers(&[]);
    let back = 36_000 * S;
    c.set_servers(&[1]);
    let ups = run(&mut c, back, back + 20 * S, |req, now| Some((12 * MS, drift_reply(req, now, PPB, 6 * MS))));
    assert_eq!(ups.len(), 1);
    let (at, _) = ups[0];
    let err = c.clock().unwrap().unix_at(at) - true_unix(at, PPB);
    assert!(err.unsigned_abs() < 10 * MS, "{} ms off", err / MS as i64);
}

#[test]
fn a_cookie_does_not_tell_the_next() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    let cookie = |r: Request<u8>| u64::from_be_bytes(r.data[40..48].try_into().unwrap());
    let first = cookie(c.poll(0).unwrap());
    let second = cookie(c.poll(TIMEOUT).unwrap());
    // What a server that saw the first can compute (xorshift64).
    let next = |mut x: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    assert!([first, first & !1].iter().all(|&s| next(s) | 1 != second | 1), "predicted");
}

#[test]
fn the_last_sample_is_kept_for_the_lan_across_a_restart() {
    let mut c = Client::new(rand);
    c.set_servers(&[1]);
    run(&mut c, 0, 100 * S, good);
    let last = c.last();
    assert!(last.is_some_and(|(_, from)| from == 1));
    c.set_servers(&[]);
    c.restart(100 * S);
    assert_eq!(c.last(), last);
    assert_eq!(c.status().synced, None);
    // Until the new server's first burst.
    c.set_servers(&[2]);
    run(&mut c, 100 * S, 110 * S, good);
    assert!(c.last().is_some_and(|(_, from)| from == 2));
}
