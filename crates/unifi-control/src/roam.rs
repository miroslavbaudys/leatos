//! Which Wi-Fi client is to connect again because another access point heard
//! it better (docs/unifi-devices.md §24). No access point says how well
//! another one hears a client now, so what counts is that it did: the
//! [`History`]. The client itself chooses where it goes; whether it helped is
//! looked at after [`JUDGE_MS`], and if not, the next try waits longer.

use crate::history::{History, ON_MS, STEP_MS, Stay};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use unifi_proto::Mac;
use unifi_proto::report::Wifi;

/// Weak for at least this long.
pub const WEAK_MS: i64 = 300_000;
/// If it was never seen at another access point.
pub const LOST_MS: i64 = 1_800_000;
/// Better by this many dB elsewhere, and not nearly weak there.
const BETTER_DB: i32 = 10;
const MARGIN_DB: i32 = 5;
/// It counts how it was heard elsewhere if it stayed there for this long.
const PROOF_MS: i64 = 600_000;
/// An access point that just started is left alone.
const UP_SECS: u32 = 300;
/// From one try to the next of the same client; doubled with each that did
/// not help, up to a day.
pub const WAIT_MS: i64 = 3_600_000;
const MAX_WAIT_MS: i64 = 24 * WAIT_MS;
/// Of any two clients.
pub const APART_MS: i64 = 60_000;
/// When it is looked at whether a try helped, and what counts as that.
pub const JUDGE_MS: i64 = 300_000;
const HELPED_DB: i32 = 5;
/// Most tries kept per client.
pub const MAX_TRIES: usize = 10;

/// An access point that can be used now.
#[derive(Clone, Debug)]
pub struct Ap<'a> {
    pub mac: Mac,
    pub wifis: &'a [Wifi],
    pub up_secs: u32,
    /// Clients it does not take.
    pub refuses: Vec<Mac>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Not known yet.
    Open,
    /// At another access point, heard so well there (dBm).
    Better(Mac, i32),
    NotBetter(Mac, i32),
    /// It connected to the same one again.
    Same,
    /// It was not seen again.
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Try {
    pub at_ms: i64,
    pub from: Mac,
    /// How it was heard there, dBm.
    pub signal: i32,
    /// Where it was heard better, and how well; `None`: it was never seen
    /// at another one.
    pub hope: Option<Mac>,
    pub hoped: i32,
    /// Kept away from there for a while, not only disconnected.
    pub away: bool,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, Default)]
struct Track {
    tries: Vec<Try>,
    /// In a row that did not help.
    failed: u32,
    /// Only disconnected, it went to the same one again.
    stuck: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Roam {
    clients: BTreeMap<Mac, Track>,
    last_ms: Option<i64>,
}

/// How a stay was heard in the last `time_ms`, or longer: the average, if
/// all of it was below `limit`.
fn weak(s: &Stay, limit: i32, now: i64, time_ms: i64) -> Option<i32> {
    let since = now - time_ms;
    // Values cover a time from their start on.
    let late: Vec<_> = s.signals().filter(|p| p.0 + STEP_MS > since).collect();
    let covered = late.first().is_some_and(|p| p.0 <= since) && late.windows(2).all(|w| w[1].0 - w[0].0 <= STEP_MS + ON_MS);
    let all = covered && late.iter().all(|p| p.1 < limit);
    all.then(|| late.iter().map(|p| p.1).sum::<i32>() / late.len() as i32)
}

impl Roam {
    /// Whom to disconnect now, below `limit` dBm: the client and the try, to
    /// be noted with [`Self::asked`] once it is asked for. The weakest first.
    pub fn pick(&self, seen: &History, aps: &[Ap], limit: i32, now_ms: u64) -> Option<(Mac, Try)> {
        let now = now_ms.cast_signed();
        if self.last_ms.is_some_and(|t| now - t < APART_MS) {
            return None;
        }
        let up = |mac: Mac| aps.iter().find(|a| a.mac == mac);
        let of = |(client, stays): (Mac, &[Stay])| {
            let s = stays.last().filter(|s| now - s.to_ms < ON_MS && up(s.ap).is_some())?;
            let track = self.clients.get(&client);
            if let Some(t) = track
                && let Some(last) = t.tries.last()
            {
                let helped = matches!(last.outcome, Outcome::Better(..));
                let wait = match last.outcome {
                    Outcome::Open => return None,
                    // Stuck: kept away from there next, at once.
                    Outcome::Same if !last.away => 0,
                    _ if last.hope.is_none() && !helped => MAX_WAIT_MS,
                    _ => (WAIT_MS << t.failed.min(5)).min(MAX_WAIT_MS),
                };
                if now - last.at_ms < wait {
                    return None;
                }
            }
            let signal = weak(s, limit, now, WEAK_MS)?;
            // How it was at each other one the last time it stayed there.
            let others: Vec<&Ap> = aps
                .iter()
                .filter(|a| a.mac != s.ap && a.up_secs >= UP_SECS && !a.refuses.contains(&client))
                .filter(|a| a.wifis.iter().any(|w| w.up && w.usage == "user" && w.ssid == s.ssid))
                .collect();
            let was = others.iter().filter_map(|a| {
                let last = stays.iter().rfind(|o| o.ap == a.mac && o.ssid == s.ssid && o.to_ms - o.from_ms >= PROOF_MS)?;
                Some((last.signal()?, a.mac))
            });
            let stuck = track.is_some_and(|t| t.stuck);
            let (hope, hoped, away) = match was.max() {
                Some((hoped, hope)) => (hoped >= signal + BETTER_DB && hoped >= limit + MARGIN_DB).then_some((Some(hope), hoped, stuck))?,
                // Never seen at another one: some always choose the same.
                None if !others.is_empty() && weak(s, limit, now, LOST_MS).is_some() => (None, 0, true),
                None => return None,
            };
            Some((client, Try { at_ms: now, from: s.ap, signal, hope, hoped, away, outcome: Outcome::Open }))
        };
        seen.clients().filter_map(of).min_by_key(|(_, t)| t.signal)
    }

    pub fn asked(&mut self, client: Mac, t: Try) {
        self.last_ms = Some(t.at_ms);
        let tries = &mut self.clients.entry(client).or_default().tries;
        if tries.len() >= MAX_TRIES {
            tries.remove(0);
        }
        tries.push(t);
    }

    /// Tries whose outcome is known now. Clients the history does not know
    /// any more are forgotten.
    pub fn judge(&mut self, seen: &History, now_ms: u64) -> Vec<(Mac, Try)> {
        let now = now_ms.cast_signed();
        let mut known = Vec::new();
        self.clients.retain(|client, track| {
            let Some(s) = seen.client(*client).and_then(|s| s.last()) else { return false };
            if let Some(t) = track.tries.last_mut().filter(|t| t.outcome == Outcome::Open && now - t.at_ms >= JUDGE_MS) {
                t.outcome = match s.signal() {
                    _ if s.to_ms <= t.at_ms + ON_MS => Outcome::Gone,
                    _ if s.ap == t.from => Outcome::Same,
                    Some(v) if v >= t.signal + HELPED_DB => Outcome::Better(s.ap, v),
                    v => Outcome::NotBetter(s.ap, v.unwrap_or(0)),
                };
                track.stuck |= t.outcome == Outcome::Same;
                track.failed = if matches!(t.outcome, Outcome::Better(..)) { 0 } else { track.failed.saturating_add(1) };
                known.push((*client, *t));
            }
            true
        });
        known
    }

    pub fn tries(&self, client: Mac) -> &[Try] {
        self.clients.get(&client).map_or(&[], |t| &t.tries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use unifi_proto::report::Client;

    const A: Mac = [2, 0, 0, 0, 0, 1];
    const B: Mac = [2, 0, 0, 0, 0, 2];
    const LAMP: Mac = [2, 0, 0, 0, 1, 1];
    const MIN: u64 = 60_000;

    struct World {
        seen: History,
        roam: Roam,
        now: u64,
        since: u64,
        b_up: u32,
        b_ssid: &'static str,
    }

    fn wifi(ssid: &str, clients: Vec<Client>) -> Vec<Wifi> {
        vec![Wifi { ssid: ssid.into(), band: "ng".into(), usage: "user".into(), up: true, clients, ..Wifi::default() }]
    }

    impl World {
        /// It was at B for an hour at `was` dBm.
        fn new(was: i32) -> World {
            let mut w = World { seen: History::default(), roam: Roam::default(), now: 60 * MIN, since: 0, b_up: 9000, b_ssid: "Home" };
            w.seen.keep(30, 0);
            w.stay(B, was, 60);
            w
        }
        /// Connects to `ap` and stays there; who was asked to leave, when.
        fn stay(&mut self, ap: Mac, dbm: i32, minutes: u64) -> Option<u64> {
            self.since = self.now;
            self.go_on(ap, dbm, minutes)
        }
        fn go_on(&mut self, ap: Mac, dbm: i32, minutes: u64) -> Option<u64> {
            let end = self.now + minutes * MIN;
            while self.now < end {
                self.now += 10_000;
                let c = Client { mac: LAMP, signal: dbm, uptime_secs: Some(((self.now - self.since) / 1000) as u32), ..Client::default() };
                self.seen.note(ap, &wifi("Home", vec![c]), self.now);
                if let Some(t) = self.pick() {
                    self.roam.asked(LAMP, t);
                    return Some(self.now);
                }
            }
            None
        }
        fn pick(&mut self) -> Option<Try> {
            self.roam.judge(&self.seen, self.now);
            let (a, b) = (wifi("Home", vec![]), wifi(self.b_ssid, vec![]));
            let aps = [Ap { mac: A, wifis: &a, up_secs: 9000, refuses: Vec::new() }, Ap { mac: B, wifis: &b, up_secs: self.b_up, refuses: Vec::new() }];
            self.roam.pick(&self.seen, &aps, -75, self.now).map(|(m, t)| {
                assert_eq!(m, LAMP);
                t
            })
        }
        fn outcome(&self) -> Outcome {
            self.roam.tries(LAMP).last().unwrap().outcome
        }
    }

    #[test]
    fn weak_for_minutes_and_better_elsewhere_before() {
        let mut w = World::new(-55);
        let at = w.stay(A, -82, 30).expect("asked");
        let after = at - w.since;
        assert!((5 * MIN..=6 * MIN).contains(&after), "{after}");
        let t = w.roam.tries(LAMP)[0];
        assert_eq!((t.from, t.signal, t.hope, t.hoped, t.outcome), (A, -82, Some(B), -55, Outcome::Open));
        // It goes there: that helped.
        assert_eq!(w.stay(B, -56, 6), None);
        assert_eq!(w.outcome(), Outcome::Better(B, -56));
        // An hour from the first at the earliest.
        let again = w.stay(A, -82, 120).expect("asked");
        assert!((60 * MIN..62 * MIN).contains(&(again - at)));
    }

    #[test]
    fn longer_and_longer_while_it_does_not_help() {
        let mut w = World::new(-55);
        let mut at = vec![w.stay(A, -82, 30).unwrap()];
        assert!(!w.roam.tries(LAMP)[0].away);
        // The same one again: kept away from there next, once that is known.
        for _ in 0..6 {
            at.push(w.stay(A, -82, 40 * 60).unwrap());
            assert!(w.roam.tries(LAMP).last().unwrap().away);
        }
        assert_eq!(w.roam.tries(LAMP)[5].outcome, Outcome::Same);
        assert!((5 * MIN..7 * MIN).contains(&(at[1] - at[0])), "{}", at[1] - at[0]);
        let hours: Vec<u64> = at[1..].windows(2).map(|w| (w[1] - w[0]) / (60 * MIN)).collect();
        assert_eq!(hours, [4, 8, 16, 24, 24]);
    }

    #[test]
    fn never_seen_at_another_one() {
        let new = || World { seen: History::default(), ..World::new(-55) };
        let mut w = new();
        let at = w.stay(A, -82, 60).expect("asked");
        assert!((30 * MIN..=36 * MIN).contains(&(at - w.since)), "{}", at - w.since);
        let t = w.roam.tries(LAMP)[0];
        assert_eq!((t.hope, t.away), (None, true));
        // It is there again: once a day only.
        let again = w.stay(A, -82, 48 * 60).expect("asked");
        assert_eq!((again - at) / (60 * MIN), 24);
        // Better elsewhere: that is known from then on.
        let mut w = new();
        w.stay(A, -82, 60).unwrap();
        assert_eq!(w.stay(B, -50, 20), None);
        assert_eq!(w.outcome(), Outcome::Better(B, -50));
        w.stay(A, -82, 120).unwrap();
        assert_eq!(w.roam.tries(LAMP)[1].hope, Some(B));
        // No other one has that network (control).
        let mut w = World { b_ssid: "Other", ..new() };
        assert_eq!(w.stay(A, -82, 60), None);
    }

    #[test]
    fn not_without_a_reason() {
        // Control: with one it is.
        assert!(World::new(-60).stay(A, -80, 30).is_some());
        for (what, was, is) in [("not weak", -50, -75), ("not clearly better there", -71, -80), ("weak there too", -72, -90)] {
            assert_eq!(World::new(was).stay(A, is, 30), None, "{what}");
        }
        let mut w = World::new(-55);
        w.b_ssid = "Other";
        assert_eq!(w.stay(A, -82, 30), None, "that network is not there");
        let mut w = World::new(-55);
        w.b_up = 100;
        assert_eq!(w.stay(A, -82, 30), None, "it just started");
        // Good again in between: from the start.
        let mut w = World::new(-55);
        assert_eq!([w.stay(A, -82, 4), w.go_on(A, -40, 5), w.go_on(A, -82, 4)], [None; 3]);
        assert!(w.go_on(A, -82, 10).is_some());
        // It was there for a moment only.
        let mut w = World { seen: History::default(), ..World::new(-55) };
        w.stay(B, -55, 5);
        assert_eq!(w.stay(A, -82, 25), None);
        // Gone meanwhile.
        let mut w = World::new(-55);
        w.stay(A, -82, 4);
        w.now += 3 * MIN;
        assert_eq!(w.pick(), None);
    }

    #[test]
    fn how_it_ended() {
        for (to, dbm, minutes, want) in [(A, -82, 6, Outcome::Same), (B, -80, 6, Outcome::NotBetter(B, -80)), (B, -60, 0, Outcome::Gone)] {
            let mut w = World::new(-55);
            w.stay(A, -82, 30).unwrap();
            if to == A {
                w.stay(A, dbm, minutes);
                assert_eq!(w.roam.tries(LAMP)[0].outcome, want);
                continue;
            }
            w.stay(to, dbm, minutes);
            w.now += if minutes == 0 { 6 * MIN } else { 0 };
            w.pick();
            assert_eq!(w.outcome(), want);
            // Heard badly there the last time, it is no reason any more.
            if to == B && minutes > 0 {
                w.go_on(B, -80, 10);
                assert_eq!(w.stay(A, -82, 300), None);
            }
        }
    }

    #[test]
    fn one_at_a_time() {
        let mut w = World::new(-55);
        w.stay(A, -82, 4);
        w.roam.last_ms = Some(w.now.cast_signed() + 5 * MIN as i64);
        let at = w.go_on(A, -82, 30).unwrap();
        assert!(at - w.since >= 10 * MIN);
    }
}
