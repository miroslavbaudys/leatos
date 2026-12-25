//! Another channel for an access point whose channel others use a lot, judged
//! by how busy it was ([`crate::air`]). Only at night, one a day; a day later
//! it is compared, and undone if it is not clearly better.
//!
//! An access point hears others mostly on its own channel, so what another
//! one is like is a guess until it was tried.
//!
//! Times kept here are Unix seconds: they are known before the clock is.

use crate::air::{Air, Band, HOUR_MS};
use crate::ap;
use crate::history::Reader;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use unifi_proto::Mac;
use unifi_proto::report::Radio;

/// Percent of the time: from here on others use a channel a lot,
pub const BUSY: u8 = 50;
/// in so many hours of the last 24.
pub const HOURS: usize = 6;
/// Less than this is not better.
pub const BETTER: u8 = 10;
/// Hours of a day that must be known to judge by it.
const KNOWN: usize = 18;
const DAY_MS: i64 = 24 * HOUR_MS;
/// Between two changes, of any access point.
pub const APART_SECS: i64 = 20 * 3600;
/// Not on the channel by then: it did not take it.
const TAKEN_SECS: i64 = 22 * 3600;
/// One that was no better is not tried again for so long.
pub const AGAIN_SECS: i64 = 28 * 86_400;
const WEEK_SECS: u32 = 7 * 86_400;
/// Weaker than this does not disturb.
const NEAR_DBM: i32 = -82;
pub const MAX_CHANGES: usize = 40;

/// A radio as it is.
#[derive(Clone, Debug)]
pub struct Look<'a> {
    pub ap: Mac,
    pub band: Band,
    pub radio: &'a Radio,
    pub channel: u8,
    pub width: u8,
    /// Its networks' own addresses.
    pub bssids: Vec<Mac>,
    /// What the config says; `None`: automatic.
    pub set: Option<u8>,
    /// May be changed though one is set.
    pub set_too: bool,
    /// The mesh link is on it, whose ends must share it.
    pub mesh: bool,
    /// It reports, and runs what it was sent.
    pub settled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Not known yet.
    Open,
    Better,
    /// Back to the one before.
    Undone,
    /// The config changed meanwhile.
    Dropped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub ap: Mac,
    pub band: Band,
    pub at: i64,
    pub from: u8,
    pub to: u8,
    /// [`Look::set`] at that time.
    pub set: Option<u8>,
    /// Used by others, the busiest [`HOURS`] of a day, percent.
    pub before: u8,
    /// `None`: not known, or it was never there.
    pub after: Option<u8>,
    pub outcome: Outcome,
    /// When it was judged.
    pub done: Option<i64>,
}

/// What is thought of a radio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Mesh,
    /// The config sets its channel.
    Set,
    /// Changed, not judged yet.
    Trying,
    /// Known for so many hours of the last day only.
    Few(u8),
    Fine,
    /// With another one of ours, so it is not known who uses it.
    Shares(Mac),
    /// Busy, but there is none to go to.
    NoFree,
    /// Busy: to this one next.
    Next(u8),
}

/// The use by others per hour since `since`, the busiest first.
fn hours(air: &Air, ap: Mac, band: Band, channel: u8, since: i64) -> Vec<u8> {
    let mut bins: BTreeMap<i64, (u32, u32)> = BTreeMap::new();
    for h in air.radios().filter(|r| (r.0, r.1) == (ap, band)).flat_map(|r| r.2) {
        if h.at_ms >= since && h.channel == channel {
            let b = bins.entry(h.at_ms.div_euclid(HOUR_MS)).or_default();
            // Parts of an hour, by how much was seen of it.
            let n = h.reports().min(1 << 12);
            *b = (b.0 + u32::from(h.others()) * n, b.1 + n);
        }
    }
    let mut v: Vec<u8> = bins.values().map(|(sum, n)| (sum / n) as u8).collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    v
}

fn peak(hours: &[u8]) -> u8 {
    let n = hours.len().clamp(1, HOURS);
    (hours.iter().take(n).map(|v| usize::from(*v)).sum::<usize>() / n) as u8
}

/// First and last MHz it uses, counted from any fixed point of the band.
fn span(band: Band, channel: u16, width: u16) -> (i32, i32) {
    let (channel, width) = (i32::from(channel), i32::from(width.clamp(20, 320)));
    if band == Band::G2 {
        return (channel * 5 - width / 2, channel * 5 + width / 2);
    }
    // Wider ones are fixed groups of 20 MHz channels.
    let base = match band {
        Band::G6 => 1,
        _ if channel >= 149 => 149,
        _ => 36,
    };
    let n = width / 5;
    let first = base + (channel - base).div_euclid(n) * n;
    (first * 5, (first + n) * 5)
}

fn overlap(band: Band, a: (u16, u16), b: (u16, u16)) -> bool {
    let (x, y) = (span(band, a.0, a.1), span(band, b.0, b.1));
    x.0 < y.1 && y.0 < x.1
}

/// They hear each other, or it is not known.
fn near(a: &Look, b: &Look) -> bool {
    let one = |a: &Look, b: &Look| a.radio.heard.iter().filter(|h| b.bssids.contains(&h.bssid)).map(|h| h.signal).max();
    one(a, b).max(one(b, a)).is_none_or(|s| s >= NEAR_DBM)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Choices {
    /// The last one last.
    changes: Vec<Change>,
}

impl Choices {
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// Nothing is chosen any more. Whether something was.
    pub fn clear(&mut self) -> bool {
        !core::mem::take(&mut self.changes).is_empty()
    }

    fn last(&self, ap: Mac, band: Band) -> Option<&Change> {
        self.changes.iter().rev().find(|c| (c.ap, c.band) == (ap, band))
    }

    /// The channel to send instead of `set`, which the config says.
    pub fn chosen(&self, ap: Mac, band: Band, set: Option<u8>) -> Option<u8> {
        self.last(ap, band).filter(|c| c.set == set).and_then(|c| match c.outcome {
            Outcome::Open | Outcome::Better => Some(c.to),
            Outcome::Undone => Some(c.from),
            Outcome::Dropped => None,
        })
    }

    pub fn why(&self, l: &Look, all: &[Look], air: &Air, now_ms: u64, unix: i64) -> Why {
        if l.mesh || l.band == Band::G6 {
            return Why::Mesh;
        }
        if l.set.is_some() && !l.set_too {
            return Why::Set;
        }
        if self.last(l.ap, l.band).is_some_and(|c| c.outcome == Outcome::Open && c.set == l.set) {
            return Why::Trying;
        }
        let now = now_ms.cast_signed();
        let day = hours(air, l.ap, l.band, l.channel, now - DAY_MS);
        if day.len() < KNOWN {
            return Why::Few(day.len() as u8);
        }
        if day[HOURS - 1] < BUSY {
            return Why::Fine;
        }
        let here = (l.channel.into(), l.width.into());
        let ours = || all.iter().filter(|o| o.ap != l.ap && o.band == l.band && near(l, o));
        if let Some(o) = ours().find(|o| overlap(l.band, here, (o.channel.into(), o.width.into()))) {
            return Why::Shares(o.ap);
        }
        let list: &[u8] = match (l.band, l.width) {
            (Band::G2, ..=20) => &[1, 6, 11],
            // Those without radar: no other needs a silent minute first, or is
            // left by itself again.
            (Band::G5, ..=20) => &[36, 40, 44, 48],
            (Band::G5, 40) => &[36, 44],
            _ => &[],
        };
        let used = peak(&day);
        let of = |c: u8| {
            let there = (u16::from(c), l.width.into());
            let bad = |x: &Change| (x.ap, x.band, x.to, x.outcome) == (l.ap, l.band, c, Outcome::Undone) && x.done.is_some_and(|d| (unix - d).abs() < AGAIN_SECS);
            if overlap(l.band, here, there) || ours().any(|o| overlap(l.band, there, (o.channel.into(), o.width.into()))) || self.changes.iter().any(bad) {
                return None;
            }
            // As it was when it was there, or as it measured it.
            let known = hours(air, l.ap, l.band, c, i64::MIN);
            let measured = l.radio.measured.iter().filter(|m| u16::from(c) == m.channel && l.radio.measured_secs < WEEK_SECS).map(|m| m.busy).max();
            let guess = if known.len() >= HOURS { Some(peak(&known)) } else { measured };
            if guess.is_some_and(|g| g.saturating_add(BETTER) > used) {
                return None;
            }
            let others = l.radio.heard.iter().filter(|h| {
                h.signal >= NEAR_DBM && h.age_secs < 86_400 && h.channel > 0 && overlap(l.band, there, (h.channel, h.width)) && !all.iter().any(|o| o.bssids.contains(&h.bssid))
            });
            // One nobody measured may be as bad: rather one known to be better.
            Some((u32::from(guess.unwrap_or(BUSY - 5)) + 5 * others.count().min(10) as u32, c))
        };
        list.iter().filter_map(|c| of(*c)).min().map_or(Why::NoFree, |(_, c)| Why::Next(c))
    }

    /// To be called at night, now and then: what was decided, with its
    /// outcome so far. [`Self::chosen`] says it from now on.
    pub fn step(&mut self, all: &[Look], air: &Air, now_ms: u64, unix: i64) -> Vec<Change> {
        let mut said = Vec::new();
        let recent = |t: i64| (0..APART_SECS).contains(&(unix - t));
        // One that turned out well is no change.
        let mut may = !self.changes.iter().any(|c| recent(c.at) || c.outcome == Outcome::Undone && c.done.is_some_and(recent));
        for l in all.iter().filter(|l| l.settled) {
            let Some(c) = self.changes.iter_mut().rev().find(|c| (c.ap, c.band) == (l.ap, l.band)).filter(|c| c.outcome == Outcome::Open) else { continue };
            if c.set != l.set || l.mesh {
                (c.outcome, c.done) = (Outcome::Dropped, Some(unix));
                continue;
            }
            let ago = unix.saturating_sub(c.at);
            let since = now_ms.cast_signed().saturating_sub(ago.saturating_mul(1000).clamp(0, DAY_MS));
            let day = hours(air, l.ap, l.band, c.to, since);
            let after = (day.len() >= KNOWN).then(|| peak(&day));
            if after.is_some_and(|a| a.saturating_add(BETTER) <= c.before) {
                c.outcome = Outcome::Better;
            } else if may && (after.is_some() || ago >= TAKEN_SECS && l.channel != c.to) {
                c.outcome = Outcome::Undone;
                may = false;
            } else {
                continue;
            }
            (c.after, c.done) = (after, Some(unix));
            said.push(*c);
        }
        if !may {
            return said;
        }
        let next = |l: &&Look| match self.why(l, all, air, now_ms, unix) {
            Why::Next(to) => Some(to),
            _ => None,
        };
        let busiest = all.iter().filter(|l| l.settled).filter_map(|l| {
            let to = next(&l)?;
            Some((peak(&hours(air, l.ap, l.band, l.channel, now_ms.cast_signed() - DAY_MS)), l, to))
        });
        if let Some((before, l, to)) = busiest.max_by_key(|b| b.0) {
            let c = Change { ap: l.ap, band: l.band, at: unix, from: l.channel, to, set: l.set, before, after: None, outcome: Outcome::Open, done: None };
            self.changes.push(c);
            // The oldest that no radio goes by any more.
            while self.changes.len() > MAX_CHANGES {
                let old = (0..self.changes.len()).find(|&i| self.changes[i + 1..].iter().any(|c| (c.ap, c.band) == (self.changes[i].ap, self.changes[i].band)));
                self.changes.remove(old.unwrap_or(0));
            }
            said.push(c);
        }
        said
    }
}

/// `channel` can be sent for that band and width.
pub fn ok(band: Band, channel: u8, width: Option<u8>) -> bool {
    match band {
        Band::G2 => ap::channel_ok(ap::Band::Ghz2, channel, width.unwrap_or(20)),
        Band::G5 => ap::channel_ok(ap::Band::Ghz5, channel, width.unwrap_or(40)),
        Band::G6 => false,
    }
}

// ---- On the disk, behind [`Air::save`] ----------------------------------------
//
// u8 changes, each: ap[6], u8 band, u8 from, u8 to, u8 set (0: automatic),
//   u8 before, u8 after (255: not known), u8 outcome, u32 at, u32 done (0: not)

const OUTCOMES: [Outcome; 4] = [Outcome::Open, Outcome::Better, Outcome::Undone, Outcome::Dropped];
pub const MAX_BYTES: usize = 1 + MAX_CHANGES * 21;

impl Choices {
    pub fn save(&self) -> Vec<u8> {
        let mut out = alloc::vec![self.changes.len() as u8];
        let secs = |t: i64| u32::try_from(t.max(0)).unwrap_or(u32::MAX).to_le_bytes();
        for c in &self.changes {
            out.extend_from_slice(&c.ap);
            out.extend([c.band as u8, c.from, c.to, c.set.unwrap_or(0), c.before, c.after.unwrap_or(255), c.outcome as u8]);
            out.extend_from_slice(&secs(c.at));
            out.extend_from_slice(&secs(c.done.unwrap_or(0)));
        }
        out
    }

    /// Nothing at all (from before there were any) is none.
    pub fn load(bytes: &[u8]) -> Option<Choices> {
        if bytes.is_empty() {
            return Some(Choices::default());
        }
        let mut r = Reader(bytes);
        let mut changes = Vec::new();
        for _ in 0..r.u8()? {
            let ap = r.array()?;
            let [band, from, to, set, before, after, outcome] = r.array()?;
            let (at, done) = (r.time(0)? / 1000, r.time(0)? / 1000);
            changes.push(Change {
                ap,
                band: *Band::ALL.get(usize::from(band))?,
                at,
                from,
                to,
                set: (set > 0).then_some(set),
                before,
                after: (after != 255).then_some(after),
                outcome: *OUTCOMES.get(usize::from(outcome))?,
                done: (done > 0).then_some(done),
            });
        }
        (r.0.is_empty() && changes.len() <= MAX_CHANGES).then_some(Choices { changes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use unifi_proto::report::{Heard, Measured, Wifi};

    const A: Mac = [2, 0, 0, 0, 0, 1];
    const B: Mac = [2, 0, 0, 0, 0, 2];
    const T0: i64 = 1_700_000_000;
    const HOUR: u64 = HOUR_MS as u64;

    struct World {
        air: Air,
        c: Choices,
        now: u64,
    }

    impl World {
        fn new() -> World {
            World { air: Air::default(), c: Choices::default(), now: 0 }
        }
        /// So many hours on a channel, used by others so much.
        fn hours(&mut self, ap: Mac, channel: u16, others: u8, n: u64) {
            for h in 0..n {
                let mut r = Radio { band: "ng".into(), ..Radio::default() };
                (r.air.busy, r.air.others) = (others, others);
                self.air.note(ap, &[r], &[Wifi { band: "ng".into(), up: true, channel, width: 20, ..Wifi::default() }], self.now + h * HOUR);
            }
        }
        fn unix(&self) -> i64 {
            T0 + (self.now / 1000).cast_signed()
        }
        fn step(&mut self, looks: &[Look]) -> Vec<Change> {
            let unix = self.unix();
            self.c.step(looks, &self.air, self.now, unix)
        }
        fn why(&self, l: &Look, all: &[Look]) -> Why {
            self.c.why(l, all, &self.air, self.now, self.unix())
        }
    }

    fn look(ap: Mac, radio: &Radio, channel: u8) -> Look<'_> {
        Look { ap, band: Band::G2, radio, channel, width: 20, bssids: vec![[ap[5]; 6]], set: None, set_too: false, mesh: false, settled: true }
    }

    #[test]
    fn a_busy_channel_is_left_and_judged_a_day_later() {
        for (after, outcome, then) in [(45, Outcome::Better, 1), (65, Outcome::Undone, 11)] {
            let r = Radio::default();
            let mut w = World::new();
            w.hours(A, 11, 70, 24);
            w.now = 24 * HOUR;
            let got = w.step(&[look(A, &r, 11)]);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].from, got[0].to, got[0].before, got[0].outcome), (11, 1, 70, Outcome::Open));
            assert_eq!(w.c.chosen(A, Band::G2, None), Some(1));
            assert_eq!(w.c.chosen(A, Band::G2, Some(6)), None, "the config says otherwise now");
            w.hours(A, 1, after, 1);
            let l = look(A, &r, 1);
            w.now += HOUR;
            assert_eq!((w.step(core::slice::from_ref(&l)), w.why(&l, &[])), (vec![], Why::Trying));
            w.hours(A, 1, after, 23);
            w.now += 23 * HOUR;
            let got = w.step(core::slice::from_ref(&l));
            assert_eq!((got.len(), got[0].outcome, got[0].after), (1, outcome, Some(after)));
            assert_eq!(w.c.chosen(A, Band::G2, None), Some(then));
            assert_eq!(w.step(&[look(A, &r, then)]), vec![], "judged once");
        }
    }

    #[test]
    fn one_that_was_no_better_is_not_tried_again() {
        let r = Radio::default();
        let mut w = World::new();
        let mut to = Vec::new();
        for _ in 0..8 {
            let on = w.c.chosen(A, Band::G2, None).unwrap_or(11);
            w.hours(A, on.into(), 70, 24);
            w.now += 24 * HOUR;
            to.extend(w.step(&[look(A, &r, on)]).iter().filter(|c| c.outcome == Outcome::Open).map(|c| c.to));
        }
        assert_eq!(to, [1, 6]);
        assert_eq!(w.why(&look(A, &r, 11), &[]), Why::NoFree);
        // A month later once more.
        w.now += 40 * 24 * HOUR;
        w.hours(A, 11, 70, 24);
        w.now += 24 * HOUR;
        assert_eq!(w.why(&look(A, &r, 11), &[]), Why::Next(1));
    }

    #[test]
    fn left_alone_and_why() {
        let r = Radio::default();
        let l = look(A, &r, 11);
        let mut w = World::new();
        w.hours(A, 11, 70, 17);
        w.now = 17 * HOUR;
        assert_eq!(w.why(&l, &[]), Why::Few(17));
        // Busy for 5 hours: not enough.
        let mut w = World::new();
        w.hours(A, 11, 95, 5);
        w.now = 5 * HOUR;
        w.hours(A, 11, 10, 19);
        w.now = 24 * HOUR;
        assert_eq!((w.why(&l, &[]), w.step(core::slice::from_ref(&l))), (Why::Fine, vec![]));
        let mut w = World::new();
        w.hours(A, 11, 70, 24);
        w.now = 24 * HOUR;
        assert_eq!(w.why(&Look { mesh: true, ..l.clone() }, &[]), Why::Mesh);
        assert_eq!(w.why(&Look { set: Some(11), ..l.clone() }, &[]), Why::Set);
        assert_eq!(w.why(&Look { set: Some(11), set_too: true, ..l.clone() }, &[]), Why::Next(1));
        assert_eq!(w.step(&[Look { settled: false, ..l.clone() }]), vec![]);
        // One of ours: on the same channel, or where it could go; far away it does not matter.
        assert_eq!(w.why(&l, &[look(B, &r, 13)]), Why::Shares(B));
        assert_eq!(w.why(&l, &[look(B, &r, 1)]), Why::Next(6));
        assert_eq!(w.why(&l, &[look(B, &r, 1), look([2, 0, 0, 0, 0, 3], &r, 6)]), Why::NoFree);
        let far = Radio { heard: vec![Heard { bssid: [2; 6], signal: -90, ..Heard::default() }], ..Radio::default() };
        assert_eq!(w.why(&look(A, &far, 11), &[look(B, &r, 1)]), Why::Next(1));
    }

    #[test]
    fn the_quietest_as_far_as_known() {
        let mut w = World::new();
        w.hours(A, 11, 70, 24);
        w.now = 24 * HOUR;
        let m = |channel, busy| Measured { channel, width: 20, busy };
        let measured = Radio { measured: vec![m(1, 40), m(6, 20)], ..Radio::default() };
        assert_eq!(w.why(&look(A, &measured, 11), &[]), Why::Next(6));
        let bad = Radio { measured: vec![m(1, 61), m(6, 90)], ..Radio::default() };
        assert_eq!(w.why(&look(A, &bad, 11), &[]), Why::NoFree);
        let old = Radio { measured_secs: WEEK_SECS, ..bad };
        assert_eq!(w.why(&look(A, &old, 11), &[]), Why::Next(1));
        let heard = Radio { heard: vec![Heard { channel: 3, width: 20, signal: -60, ..Heard::default() }, Heard { channel: 1, width: 20, signal: -60, ..Heard::default() }], ..Radio::default() };
        assert_eq!(w.why(&look(A, &heard, 11), &[]), Why::Next(6));
    }

    #[test]
    fn one_a_day_the_busiest_first_and_never_one_that_did_not_take_it() {
        let r = Radio::default();
        let mut w = World::new();
        w.hours(A, 11, 60, 24);
        w.hours(B, 11, 80, 24);
        w.now = 24 * HOUR;
        // They do not hear each other.
        let far = Radio { heard: vec![Heard { bssid: [1; 6], signal: -95, ..Heard::default() }], ..Radio::default() };
        let looks = [look(A, &r, 11), look(B, &far, 11)];
        assert_eq!(w.step(&looks).iter().map(|c| c.ap).collect::<Vec<_>>(), [B]);
        w.now += HOUR;
        assert_eq!(w.step(&looks), vec![]);
        // B never went there: undone, which is that day's change.
        w.hours(A, 11, 60, 23);
        w.now += 23 * HOUR;
        let got = w.step(&looks);
        assert_eq!((got.len(), got[0].ap, got[0].outcome, got[0].after), (1, B, Outcome::Undone, None));
        assert_eq!(w.c.chosen(B, Band::G2, None), Some(11));
        // Set by hand meanwhile: no longer ours to judge.
        let mut w = World::new();
        w.hours(A, 11, 60, 24);
        w.now = 24 * HOUR;
        w.step(&looks[..1]);
        w.now += 24 * HOUR;
        assert_eq!(w.step(&[Look { set: Some(1), ..looks[0].clone() }]), vec![]);
        assert_eq!((w.c.changes()[0].outcome, w.c.chosen(A, Band::G2, Some(1))), (Outcome::Dropped, None));
    }

    #[test]
    fn five_gigahertz_without_radar() {
        assert!(overlap(Band::G5, (48, 40), (44, 20)) && !overlap(Band::G5, (48, 40), (40, 40)) && overlap(Band::G5, (48, 40), (36, 80)));
        assert!(!overlap(Band::G2, (1, 20), (6, 20)) && overlap(Band::G2, (1, 20), (4, 20)));
        let mut w = World::new();
        for h in 0..24 {
            let mut r = Radio { band: "na".into(), ..Radio::default() };
            (r.air.busy, r.air.others) = (80, 80);
            w.air.note(A, &[r], &[Wifi { band: "na".into(), up: true, channel: 100, width: 40, ..Wifi::default() }], h * HOUR);
        }
        w.now = 24 * HOUR;
        let r = Radio::default();
        for (width, why) in [(20, Why::Next(36)), (40, Why::Next(36)), (80, Why::NoFree)] {
            assert_eq!(w.why(&Look { band: Band::G5, width, ..look(A, &r, 100) }, &[]), why);
        }
        assert!(ok(Band::G5, 36, None) && ok(Band::G2, 11, None) && !ok(Band::G2, 14, None) && !ok(Band::G5, 48, Some(80).filter(|_| false).or(Some(160))));
    }

    #[test]
    fn it_survives_a_restart() {
        let mut c = Choices::default();
        assert_eq!(Choices::load(&[]), Some(c.clone()));
        for n in 0..3 {
            c.changes.push(Change { ap: A, band: Band::G5, at: T0 + n, from: 36, to: 44, set: (n == 1).then_some(36), before: 70, after: (n > 0).then_some(20), outcome: OUTCOMES[n as usize], done: (n > 0).then_some(T0) });
        }
        let saved = c.save();
        assert_eq!(Choices::load(&saved), Some(c.clone()));
        assert!(saved.len() <= MAX_BYTES);
        for bad in [&saved[..saved.len() - 1], &[&saved[..], &[0]].concat(), &[41], &[1, 0, 0, 0, 0, 0, 0, 7]] {
            assert_eq!(Choices::load(bad), None);
        }
        assert!(c.clear() && !c.clear());
    }
}
