//! What is wrong with the UniFi devices (docs/unifi-devices.md §25), from
//! their reports: problems now, and those that ended.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use unifi_proto::{Mac, Report};

/// Silent for so long: offline. A restart takes about two minutes.
pub const OFFLINE_MS: u64 = 180_000;
/// Not right at once: a cable just plugged in, settings on their way.
pub const HOLD_MS: u64 = 300_000;
/// A port blocked for longer: not while the switches agree on their tree.
pub const BLOCKED_MS: u64 = 60_000;
/// Errors and lost links of a port are counted over this time.
pub const HOUR_MS: u64 = 3_600_000;
pub const ERRORS: u32 = 10;
pub const DROPS: u32 = 4;
/// Of a port to anything else, which may sleep.
pub const DROPS_ANY: u32 = 12;
/// After a restart or a port's power off and on was asked for.
pub const EXPECTED_MS: u64 = 600_000;
/// Most problems kept that ended.
pub const MAX_PAST: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    Offline,
    /// Over at once: `a` its uptime before, in seconds.
    Restarted,
    Hot,
    /// Its configuration is refused or failed.
    Config,
    /// It has a cable, but hangs on another access point by radio.
    ByRadio,
    /// `a` errors in an hour.
    Errors,
    /// The link was lost `a` times in an hour.
    Drops,
    /// Between two UniFi devices: `a` Mbit/s, `b` before.
    Slow,
    /// The spanning tree does not use it: there is another way.
    Blocked,
}

impl What {
    pub fn name(self) -> &'static str {
        match self {
            What::Offline => "offline",
            What::Restarted => "restarted",
            What::Hot => "hot",
            What::Config => "config",
            What::ByRadio => "by radio",
            What::Errors => "errors",
            What::Drops => "drops",
            What::Slow => "slow",
            What::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Problem {
    pub what: What,
    pub device: Mac,
    /// 0: the device.
    pub port: u8,
    pub since_ms: u64,
    pub until_ms: Option<u64>,
    pub a: u32,
    pub b: u32,
}

/// A device as it is now.
#[derive(Clone, Copy, Debug)]
pub struct Look<'a> {
    pub mac: Mac,
    /// `None`: not since the router's start.
    pub seen_ms: Option<u64>,
    pub report: Option<&'a Report>,
    /// Ports that lead to other UniFi devices or the router.
    pub links: &'a [u8],
    pub config_bad: bool,
    /// Its configuration gives it a cable.
    pub cable: bool,
}

#[derive(Clone, Debug, Default)]
struct Port {
    /// The counters of the last report; `None`: none yet.
    last: Option<(u64, u32)>,
    /// When how many errors and lost links were new.
    new: VecDeque<(u64, u32, u32)>,
    /// Its best speed so far.
    best: u32,
}

#[derive(Clone, Debug, Default)]
struct Known {
    /// Of the last report looked at.
    seen_ms: u64,
    uptime: u64,
    ports: BTreeMap<u8, Port>,
}

type Key = (Mac, What, u8);

#[derive(Clone, Debug, Default)]
pub struct Watch {
    known: BTreeMap<Mac, Known>,
    /// Since when, not all of them problems yet.
    signs: BTreeMap<Key, u64>,
    now: BTreeMap<Key, Problem>,
    past: VecDeque<Problem>,
    expected_until: u64,
}

impl Watch {
    /// A restart was asked for: none of the next minutes is news.
    pub fn expect(&mut self, now_ms: u64) {
        self.expected_until = now_ms + EXPECTED_MS;
    }

    pub fn current(&self) -> impl Iterator<Item = &Problem> {
        self.now.values()
    }

    /// The last one first.
    pub fn past(&self) -> impl Iterator<Item = &Problem> {
        self.past.iter()
    }

    fn end(&mut self, p: Problem) {
        self.past.truncate(MAX_PAST - 1);
        self.past.push_front(p);
    }

    /// Looks at all adopted devices; what began (`until_ms` is `None`) and
    /// what ended since.
    pub fn step(&mut self, looks: &[Look], now_ms: u64) -> Vec<Problem> {
        // What is there now: since when at the latest, how long it may be.
        let mut found: BTreeMap<Key, (u64, u64, u32, u32)> = BTreeMap::new();
        let mut news = Vec::new();
        self.known.retain(|m, _| looks.iter().any(|l| l.mac == *m));
        for l in looks {
            let seen = l.seen_ms.unwrap_or(0);
            if now_ms.saturating_sub(seen) >= OFFLINE_MS {
                // The rest is not known now: it stays as it was.
                let open = self.now.iter().filter(|(k, _)| k.0 == l.mac);
                found.extend(open.map(|(k, p)| (*k, (p.since_ms, 0, p.a, p.b))));
                found.insert((l.mac, What::Offline, 0), (seen, 0, 0, 0));
                continue;
            }
            if l.config_bad {
                found.insert((l.mac, What::Config, 0), (now_ms, HOLD_MS, 0, 0));
            }
            let Some(r) = l.report else { continue };
            if r.overheating {
                found.insert((l.mac, What::Hot, 0), (now_ms, 0, 0, 0));
            }
            if l.cable && r.uplink.starts_with("vwiresta") {
                found.insert((l.mac, What::ByRadio, 0), (now_ms, HOLD_MS, 0, 0));
            }
            let k = self.known.entry(l.mac).or_default();
            let fresh = k.seen_ms != seen;
            // Some reports do not say it.
            if fresh && r.uptime_secs > 0 {
                if r.uptime_secs.saturating_add(30) < k.uptime && now_ms >= self.expected_until {
                    let began = now_ms.saturating_sub(r.uptime_secs.saturating_mul(1000));
                    news.push(Problem { what: What::Restarted, device: l.mac, port: 0, since_ms: began, until_ms: Some(now_ms), a: k.uptime.try_into().unwrap_or(u32::MAX), b: 0 });
                }
                k.uptime = r.uptime_secs;
            }
            k.seen_ms = seen;
            for p in &r.ports {
                if p.blocked() {
                    found.insert((l.mac, What::Blocked, p.idx), (now_ms, BLOCKED_MS, 0, 0));
                }
                let port = k.ports.entry(p.idx).or_default();
                if fresh {
                    let (e, d) = port.last.map_or((0, 0), |(e, d)| (p.errors.saturating_sub(e), p.link_downs.saturating_sub(d)));
                    port.last = Some((p.errors, p.link_downs));
                    if e > 0 || d > 0 {
                        let e = e.try_into().unwrap_or(u32::MAX);
                        match port.new.back_mut() {
                            // One entry a minute is enough.
                            Some(n) if now_ms.saturating_sub(n.0) < 60_000 => (n.1, n.2) = (n.1.saturating_add(e), n.2.saturating_add(d)),
                            _ => port.new.push_back((now_ms, e, d)),
                        }
                    }
                }
                port.new.retain(|n| now_ms.saturating_sub(n.0) < HOUR_MS);
                let sum = port.new.iter().fold((0u32, 0u32), |s, n| (s.0.saturating_add(n.1), s.1.saturating_add(n.2)));
                let first = port.new.front().map_or(now_ms, |n| n.0);
                if sum.0 >= ERRORS {
                    found.insert((l.mac, What::Errors, p.idx), (first, 0, sum.0, 0));
                }
                if sum.1 >= if l.links.contains(&p.idx) { DROPS } else { DROPS_ANY } {
                    found.insert((l.mac, What::Drops, p.idx), (first, 0, sum.1, 0));
                }
                if !l.links.contains(&p.idx) {
                    // Whatever else is there may sleep, or be another one soon.
                    port.best = 0;
                } else if p.up && p.speed > 0 {
                    if p.speed < port.best {
                        found.insert((l.mac, What::Slow, p.idx), (now_ms, HOLD_MS, p.speed, port.best));
                    }
                    port.best = port.best.max(p.speed);
                }
            }
        }
        self.signs.retain(|k, _| found.contains_key(k));
        for (key, (since, hold, a, b)) in &found {
            let since = *self.signs.entry(*key).or_insert(*since);
            if now_ms.saturating_sub(since) < *hold {
                continue;
            }
            let p = self.now.entry(*key).or_insert_with(|| {
                let p = Problem { what: key.1, device: key.0, port: key.2, since_ms: since, until_ms: None, a: *a, b: *b };
                news.push(p);
                p
            });
            (p.a, p.b) = (*a, *b);
        }
        let over: Vec<Key> = self.now.keys().filter(|k| !found.contains_key(k)).copied().collect();
        for k in over {
            if let Some(p) = self.now.remove(&k) {
                // Nobody is told about a device that is not ours any more.
                if looks.iter().any(|l| l.mac == k.0) {
                    news.push(Problem { until_ms: Some(now_ms), ..p });
                }
            }
        }
        for p in news.iter().filter(|p| p.until_ms.is_some()) {
            self.end(*p);
        }
        news
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const A: Mac = [2, 0, 0, 0, 0, 1];
    const MIN: u64 = 60_000;

    fn report(uptime: u64, port: unifi_proto::report::Port) -> Report {
        Report { mac: A, uptime_secs: uptime, ports: vec![unifi_proto::report::Port { idx: 3, up: true, speed: 1000, ..port }], ..Report::default() }
    }
    #[test]
    fn a_loop() {
        let port = |state: &str, up| Report { uptime_secs: 9, ports: vec![unifi_proto::report::Port { idx: 2, up, stp_state: state.into(), ..Default::default() }], ..Report::default() };
        let mut w = Watch::default();
        for (r, t, want) in [
            (port("discarding", true), 1, None),
            (port("discarding", true), BLOCKED_MS, None),
            (port("discarding", true), BLOCKED_MS + 1, Some(false)),
            (port("blocking", true), BLOCKED_MS + 2, None),
            (port("forwarding", true), BLOCKED_MS + 3, Some(true)),
            // Without a link it says the same.
            (port("discarding", false), 2 * BLOCKED_MS, None),
            (port("discarding", false), 3 * BLOCKED_MS, None),
        ] {
            let got: Vec<_> = w.step(&[look(&r, t)], t).iter().map(|p| (p.what, p.port, p.until_ms.is_some())).collect();
            assert_eq!(got, want.map(|over| (What::Blocked, 2, over)).into_iter().collect::<Vec<_>>(), "{t}");
        }
    }

    fn look(r: &Report, seen: u64) -> Look<'_> {
        Look { mac: A, seen_ms: Some(seen), report: Some(r), links: &[3], config_bad: false, cable: true }
    }
    fn at(p: &[Problem]) -> Vec<(What, u8, u32, u32, bool)> {
        p.iter().map(|p| (p.what, p.port, p.a, p.b, p.until_ms.is_some())).collect()
    }
    /// All of it reported anew at `now`.
    fn step(w: &mut Watch, r: &Report, now: u64) -> Vec<(What, u8, u32, u32, bool)> {
        at(&w.step(&[look(r, now)], now))
    }

    #[test]
    fn offline_and_back() {
        let (mut w, r) = (Watch::default(), report(1000, Default::default()));
        assert_eq!(step(&mut w, &r, 10 * MIN), []);
        assert_eq!(at(&w.step(&[look(&r, 10 * MIN)], 13 * MIN - 1)), []);
        assert_eq!(at(&w.step(&[look(&r, 10 * MIN)], 13 * MIN)), [(What::Offline, 0, 0, 0, false)]);
        assert_eq!(at(&w.step(&[look(&r, 10 * MIN)], 20 * MIN)), [], "said once");
        let p = *w.current().next().unwrap();
        assert_eq!((w.current().count(), p.since_ms), (1, 10 * MIN));
        assert_eq!(step(&mut w, &report(1600, Default::default()), 21 * MIN), [(What::Offline, 0, 0, 0, true)]);
        assert_eq!((w.current().count(), w.past().next().unwrap().until_ms), (0, Some(21 * MIN)));
        // What else was wrong is neither over nor new meanwhile.
        let mut w = Watch::default();
        let hot = Report { overheating: true, ..r.clone() };
        assert_eq!(step(&mut w, &hot, 10 * MIN).len(), 1);
        assert_eq!(at(&w.step(&[look(&hot, 10 * MIN)], 14 * MIN)), [(What::Offline, 0, 0, 0, false)]);
        assert_eq!((w.step(&[look(&hot, 10 * MIN)], 90 * MIN).len(), w.current().count()), (0, 2));
        assert_eq!(step(&mut w, &hot, 91 * MIN), [(What::Offline, 0, 0, 0, true)]);
        assert_eq!(step(&mut w, &r, 92 * MIN), [(What::Hot, 0, 0, 0, true)]);
        // Not heard since the router started: it gets its time, too.
        let none = Look { seen_ms: None, report: None, ..look(&r, 0) };
        let mut w = Watch::default();
        assert_eq!((w.step(&[none], 2 * MIN).len(), w.step(&[none], 3 * MIN).len()), (0, 1));
        // Forgotten: no news.
        assert_eq!((w.step(&[], 4 * MIN).len(), w.current().count(), w.past().count()), (0, 0, 0));
    }

    #[test]
    fn a_restart_nobody_asked_for() {
        let mut w = Watch::default();
        step(&mut w, &report(5000, Default::default()), MIN);
        // The same report again is no news, nor one without a time.
        assert_eq!(step(&mut w, &report(0, Default::default()), MIN + 1), []);
        assert_eq!(step(&mut w, &report(5010, Default::default()), 2 * MIN), []);
        assert_eq!(step(&mut w, &report(40, Default::default()), 4 * MIN), [(What::Restarted, 0, 5010, 0, true)]);
        assert_eq!((w.past().next().unwrap().since_ms, w.current().count()), (4 * MIN - 40_000, 0));
        step(&mut w, &report(5000, Default::default()), 90 * MIN);
        w.expect(90 * MIN);
        assert_eq!(step(&mut w, &report(40, Default::default()), 93 * MIN), [], "asked for");
        // A device may claim anything (found by fuzzing).
        for up in [u64::MAX, u64::MAX - 1, u64::MAX / 2, 1] {
            step(&mut w, &report(up, Default::default()), 200 * MIN + up % 7);
        }
    }

    #[test]
    fn errors_and_lost_links_within_an_hour() {
        let port = |errors, link_downs| unifi_proto::report::Port { errors, link_downs, ..Default::default() };
        let mut w = Watch::default();
        // What it counted before is no news (control).
        assert_eq!(step(&mut w, &report(1, port(5000, 180)), MIN), []);
        assert_eq!(step(&mut w, &report(2, port(5009, 183)), 2 * MIN), []);
        assert_eq!(step(&mut w, &report(3, port(5010, 184)), 30 * MIN), [(What::Errors, 3, 10, 0, false), (What::Drops, 3, 4, 0, false)]);
        assert_eq!(step(&mut w, &report(4, port(5010, 184)), 61 * MIN), []);
        assert_eq!(step(&mut w, &report(5, port(5010, 184)), 63 * MIN).len(), 2, "an hour on, both over");
        assert_eq!(w.current().count(), 0);
        // Anything else may sleep.
        let mut other = Watch::default();
        for (i, (downs, want)) in [(0, 0), (11, 0), (12, 1)].into_iter().enumerate() {
            let (r, t) = (report(1, port(0, downs)), (i as u64 + 1) * MIN);
            assert_eq!(other.step(&[Look { links: &[], ..look(&r, t) }], t).len(), want);
        }
        // It restarted and counts from zero.
        assert_eq!(step(&mut w, &report(6, port(3, 1)), 70 * MIN), []);
        assert_eq!(step(&mut w, &report(7, port(4, 2)), 71 * MIN), []);
    }

    #[test]
    fn slower_than_before_only_between_unifi_devices() {
        let slow = |mut r: Report| {
            r.ports[0].speed = 100;
            r
        };
        for (links, want) in [(&[3u8][..], 1), (&[][..], 0)] {
            let mut w = Watch::default();
            let (r, s) = (report(1, Default::default()), slow(report(2, Default::default())));
            w.step(&[Look { links, ..look(&r, MIN) }], MIN);
            assert_eq!(w.step(&[Look { links, ..look(&s, 2 * MIN) }], 2 * MIN), [], "it may just negotiate");
            let news = w.step(&[Look { links, ..look(&s, 7 * MIN) }], 7 * MIN);
            assert_eq!(news.len(), want);
            if want == 1 {
                assert_eq!(at(&news), [(What::Slow, 3, 100, 1000, false)]);
                assert_eq!(step(&mut w, &r, 8 * MIN), [(What::Slow, 3, 100, 1000, true)]);
            }
        }
        // Always been 100 (control).
        let mut w = Watch::default();
        let s = slow(report(2, Default::default()));
        assert_eq!([step(&mut w, &s, MIN), step(&mut w, &s, 20 * MIN)], [vec![], vec![]]);
    }

    #[test]
    fn by_radio_config_and_heat() {
        let mut r = report(1, Default::default());
        (r.uplink, r.overheating) = ("vwiresta1".into(), true);
        let mut w = Watch::default();
        assert_eq!(step(&mut w, &r, MIN), [(What::Hot, 0, 0, 0, false)]);
        assert_eq!(step(&mut w, &r, 6 * MIN), [(What::ByRadio, 0, 0, 0, false)]);
        let mesh = Look { cable: false, config_bad: true, ..look(&r, 7 * MIN) };
        assert_eq!(at(&w.step(&[mesh], 7 * MIN)), [(What::ByRadio, 0, 0, 0, true)], "as it is to");
        assert_eq!(at(&w.step(&[Look { seen_ms: Some(12 * MIN), ..mesh }], 12 * MIN)), [(What::Config, 0, 0, 0, false)]);
    }

    #[test]
    fn only_the_last_ones_are_kept() {
        let mut w = Watch::default();
        for i in 1..=50 {
            step(&mut w, &report(if i % 2 == 0 { 5000 } else { 10 }, Default::default()), i * MIN);
        }
        assert_eq!(w.past().count(), 24);
        for i in 51..=99 {
            step(&mut w, &report(if i % 2 == 0 { 5000 } else { 10 }, Default::default()), i * MIN);
        }
        assert_eq!(w.past().count(), MAX_PAST);
    }
}
