//! How busy each access point's channels were, hour by hour, and how much of
//! that was others: what a choice of channel can be judged by. From the
//! access points' reports.
//!
//! Times as in [`crate::history`]: milliseconds since the router's start.

use crate::history::{CLOCK_MS, Reader};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use unifi_proto::Mac;
use unifi_proto::report::{Radio, Wifi};

pub const HOUR_MS: i64 = 3_600_000;
pub const KEEP_MS: i64 = 14 * 24 * HOUR_MS;
/// Most radios kept; no new ones after that until one is too old.
pub const MAX_RADIOS: usize = 64;
/// Most entries per radio: more than the hours, for restarts and changes of
/// the channel.
pub const MAX_HOURS: usize = 480;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Band {
    G2,
    G5,
    G6,
}

impl Band {
    pub const ALL: [Band; 3] = [Band::G2, Band::G5, Band::G6];

    /// As in the reports.
    pub fn name(self) -> &'static str {
        match self {
            Band::G2 => "ng",
            Band::G5 => "na",
            Band::G6 => "6e",
        }
    }
}

/// An hour from `at_ms` on, less if the channel changed: averages, percent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hour {
    pub at_ms: i64,
    pub channel: u8,
    pub width: u8,
    busy: u32,
    others: u32,
    n: u32,
}

impl Hour {
    /// In use, by anyone.
    pub fn busy(&self) -> u8 {
        (self.busy / self.n) as u8
    }

    /// Not by the access point or its clients. Another one of ours on the
    /// same channel counts, too: the access point cannot tell.
    pub fn others(&self) -> u8 {
        (self.others / self.n) as u8
    }

    /// Of how many reports.
    pub fn reports(&self) -> u32 {
        self.n
    }

    /// `next` belongs to this hour.
    fn takes(&self, next: &Hour) -> bool {
        next.at_ms - self.at_ms < HOUR_MS && (self.channel, self.width) == (next.channel, next.width)
    }

    fn add(&mut self, o: &Hour) {
        (self.busy, self.others, self.n) = (self.busy + o.busy, self.others + o.others, self.n + o.n);
    }
}

#[derive(Clone, Debug, Default)]
pub struct Air {
    radios: BTreeMap<(Mac, Band), Vec<Hour>>,
}

impl Air {
    /// What an access point just reported.
    pub fn note(&mut self, ap: Mac, radios: &[Radio], wifis: &[Wifi], now_ms: u64) {
        let now = now_ms.cast_signed();
        for r in radios {
            let Some(band) = Band::ALL.into_iter().find(|b| b.name() == r.band) else { continue };
            let Some(w) = wifis.iter().find(|w| w.band == r.band && w.up && w.channel > 0) else { continue };
            let Ok(channel) = u8::try_from(w.channel) else { continue };
            let new = Hour {
                at_ms: now,
                channel,
                width: u8::try_from(w.width).unwrap_or(0),
                busy: r.air.busy.min(100).into(),
                others: r.air.others.min(100).into(),
                n: 1,
            };
            if self.radios.len() >= MAX_RADIOS && !self.radios.contains_key(&(ap, band)) {
                self.prune(now);
                if self.radios.len() >= MAX_RADIOS {
                    continue;
                }
            }
            let hours = self.radios.entry((ap, band)).or_default();
            match hours.last_mut() {
                Some(h) if h.takes(&new) => h.add(&new),
                _ => {
                    hours.push(new);
                    trim(hours, now);
                }
            }
        }
    }

    fn prune(&mut self, now: i64) {
        self.radios.retain(|_, h| {
            trim(h, now);
            !h.is_empty()
        });
    }

    /// Each radio's hours, the last one last.
    pub fn radios(&self) -> impl Iterator<Item = (Mac, Band, &[Hour])> {
        self.radios.iter().map(|((m, b), h)| (*m, *b, h.as_slice()))
    }
}

fn trim(hours: &mut Vec<Hour>, now: i64) {
    hours.retain(|h| now - h.at_ms < KEEP_MS);
    hours.drain(..hours.len().saturating_sub(MAX_HOURS));
}

// ---- On the disk -------------------------------------------------------------
//
// u16 radios, each: ap[6], u8 band (0 = 2.4, 1 = 5, 2 = 6 GHz), u16 hours, each:
//   u32 at, u8 channel, u8 width, u8 busy, u8 others, u16 of how many reports
//
// Numbers little endian; times in Unix seconds. Behind it the choices
// ([`crate::channel`]).

pub const VERSION: u32 = 1;
/// The most [`Air::save`] gives.
pub const MAX_BYTES: usize = 2 + MAX_RADIOS * (9 + MAX_HOURS * 10);

impl Air {
    /// All of it, or `None`: there is nothing. `started_ms`: the Unix time of
    /// the router's start.
    pub fn save(&self, started_ms: i64) -> Option<Vec<u8>> {
        if self.radios.is_empty() {
            return None;
        }
        let mut out = (self.radios.len() as u16).to_le_bytes().to_vec();
        for ((ap, band), hours) in &self.radios {
            out.extend_from_slice(ap);
            out.push(*band as u8);
            out.extend_from_slice(&(hours.len() as u16).to_le_bytes());
            for h in hours {
                let at = h.at_ms.saturating_add(started_ms).div_euclid(1000).max(0);
                out.extend_from_slice(&u32::try_from(at).unwrap_or(u32::MAX).to_le_bytes());
                out.extend([h.channel, h.width, h.busy(), h.others()]);
                out.extend_from_slice(&u16::try_from(h.n).unwrap_or(u16::MAX).to_le_bytes());
            }
        }
        Some(out)
    }

    /// What is behind it.
    pub fn rest(bytes: &[u8]) -> Option<&[u8]> {
        Self::read(bytes, 0).map(|r| r.1)
    }

    /// Reads all or nothing.
    #[allow(clippy::type_complexity)]
    fn read(bytes: &[u8], started_ms: i64) -> Option<(BTreeMap<(Mac, Band), Vec<Hour>>, &[u8])> {
        let mut r = Reader(bytes);
        let mut radios = BTreeMap::new();
        for _ in 0..r.u16()? {
            let key = (r.array::<6>()?, *Band::ALL.get(usize::from(r.u8()?))?);
            let mut hours: Vec<Hour> = Vec::new();
            for _ in 0..r.u16()? {
                let at_ms = r.time(started_ms)?;
                let [channel, width, busy, others] = r.array()?;
                let n = u32::from(r.u16()?);
                if busy > 100 || others > 100 || n == 0 || channel == 0 || hours.last().is_some_and(|h| h.at_ms > at_ms) {
                    return None;
                }
                hours.push(Hour { at_ms, channel, width, busy: u32::from(busy) * n, others: u32::from(others) * n, n });
            }
            if hours.is_empty() || hours.len() > MAX_HOURS || radios.insert(key, hours).is_some() {
                return None;
            }
        }
        (radios.len() <= MAX_RADIOS).then_some((radios, r.0))
    }

    /// Adds what [`Self::save`] gave before a restart to what was seen since.
    /// `None`: it does not read, nothing changed. Else how many hours.
    pub fn load(&mut self, bytes: &[u8], started_ms: i64, now_ms: u64) -> Option<usize> {
        let now = now_ms.cast_signed();
        let mut count = 0;
        for (key, mut hours) in Self::read(bytes, started_ms)?.0 {
            let new = self.radios.remove(&key).unwrap_or_default();
            // Later than what came after it: the clock was wrong, then or now.
            let end = new.first().map_or(now + CLOCK_MS, |h| h.at_ms);
            hours.retain(|h| h.at_ms <= end);
            count += hours.len();
            for h in &mut hours {
                h.at_ms = h.at_ms.min(now);
            }
            for h in new {
                match hours.last_mut() {
                    Some(last) if last.takes(&h) => last.add(&h),
                    _ => hours.push(h),
                }
            }
            self.radios.insert(key, hours);
        }
        self.prune(now);
        while self.radios.len() > MAX_RADIOS {
            self.radios.pop_last();
        }
        Some(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const A: Mac = [2, 0, 0, 0, 0, 1];
    const HOUR: u64 = HOUR_MS as u64;
    /// The Unix time of a start.
    const BOOT: i64 = 1_700_000_000_000;

    fn note(a: &mut Air, channel: u32, busy: u8, others: u8, now: u64) {
        let mut r = Radio { band: "ng".into(), ..Radio::default() };
        (r.air.busy, r.air.others) = (busy, others);
        let on = |up, channel| Wifi { band: "ng".into(), up, channel: channel as _, width: 20, ..Wifi::default() };
        // One that is down has no channel to speak of; a radio without any is not on the air.
        let quiet = Radio { band: "na".into(), ..Radio::default() };
        a.note(A, &[r, quiet], &[on(false, 13), on(true, channel)], now);
    }

    fn hours(a: &Air) -> Vec<(i64, u8, u8, u8)> {
        a.radios().flat_map(|(_, _, h)| h).map(|h| (h.at_ms / HOUR_MS, h.channel, h.busy(), h.others())).collect()
    }

    #[test]
    fn an_average_per_hour_and_channel() {
        let mut a = Air::default();
        for (t, busy) in [(0, 10), (HOUR / 2, 30), (HOUR, 50)] {
            note(&mut a, 1, busy, busy / 2, t);
        }
        assert_eq!(hours(&a), [(0, 1, 20, 10), (1, 1, 50, 25)]);
        note(&mut a, 6, 200, 0, HOUR + 10);
        assert_eq!(hours(&a)[2], (1, 6, 100, 0), "another channel: anew");
        assert_eq!(a.radios().count(), 1);
    }

    #[test]
    fn two_weeks_and_no_more() {
        let mut a = Air::default();
        for h in 0..400 {
            note(&mut a, 1, 5, 5, h * HOUR);
        }
        assert_eq!((hours(&a).len(), hours(&a)[0].0), (336, 64));
        // The channel changes with every report.
        for i in 0..2000 {
            note(&mut a, 1 + i % 2, 5, 5, 400 * HOUR + u64::from(i));
        }
        assert_eq!(hours(&a).len(), MAX_HOURS);
    }

    #[test]
    fn it_survives_a_restart() {
        let mut a = Air::default();
        note(&mut a, 1, 40, 20, 0);
        note(&mut a, 1, 60, 30, 5 * HOUR);
        let saved = a.save(BOOT).unwrap();
        assert!(saved.len() <= MAX_BYTES);
        // Started again 10 minutes later; one report came before the clock was known.
        let (mut b, boot) = (Air::default(), BOOT + 5 * HOUR_MS + 600_000);
        note(&mut b, 1, 20, 10, 20_000);
        assert_eq!(b.load(&saved, boot, 30_000), Some(2));
        let h: Vec<_> = b.radios().flat_map(|(_, _, h)| h).map(|h| (h.at_ms, h.busy(), h.others())).collect();
        assert_eq!(h, [(-5 * HOUR_MS - 600_000, 40, 20), (-600_000, 40, 20)], "the same hour goes on");
        // From the future: the clock was wrong.
        let mut c = Air::default();
        c.load(&saved, BOOT - 9 * HOUR_MS, 30_000).unwrap();
        assert_eq!(c.radios().count(), 0);
        for bad in [&saved[..saved.len() - 1], &[1, 0, 2, 0, 0, 0, 0, 1, 3, 0, 0]] {
            assert_eq!(b.load(bad, boot, 30_000), None);
        }
        assert_eq!((hours(&b).len(), Air::default().save(BOOT)), (2, None));
        assert_eq!(Air::rest(&[&saved[..], &[7, 8]].concat()), Some(&[7, 8][..]));
    }

    #[test]
    fn no_more_radios_than_there_is_room_for() {
        let mut a = Air::default();
        let r = vec![Radio { band: "6e".into(), ..Radio::default() }];
        let w = vec![Wifi { band: "6e".into(), up: true, channel: 5, ..Wifi::default() }];
        for n in 0..100 {
            a.note([2, 0, 0, 0, 1, n], &r, &w, 0);
        }
        assert_eq!(a.radios().count(), MAX_RADIOS);
        a.note([2, 0, 0, 0, 1, 99], &r, &w, KEEP_MS as u64);
        assert_eq!(a.radios().count(), 1, "the old ones made room");
    }
}
