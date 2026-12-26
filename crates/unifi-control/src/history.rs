//! Where each Wi-Fi client was: at which access point, since when, and how
//! well that one heard it. From the access points' reports. It tells who was
//! in which room, so it goes to the disk only if asked ([`History::save`]).
//!
//! An access point can go on listing a client that moved to another one, so
//! what counts is **when it connected**: the later connection is where it is.
//!
//! Times are milliseconds since the router's start, negative before it: the
//! clock may be set later. On the disk they are Unix time.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use unifi_proto::Mac;
use unifi_proto::report::Wifi;

const HOUR_MS: i64 = 3_600_000;
pub const DAY_MS: i64 = 24 * HOUR_MS;
/// The longest [`History::keep`].
pub const MAX_DAYS: u32 = 31;
/// Most clients kept; the one not seen for longest goes.
pub const MAX_CLIENTS: usize = 256;
/// Most stays kept per client.
pub const MAX_STAYS: usize = 512;
/// One signal value is the average over this time; over an hour once it is
/// older than a day.
pub const STEP_MS: i64 = 300_000;
/// Seen within this time: it is connected. Some reports.
pub const ON_MS: i64 = 60_000;
/// Away from an access point for longer than this: another stay.
const GAP_MS: i64 = 300_000;
/// Two reports of one connection can disagree by this much about its start.
const JITTER_MS: i64 = 3_000;
/// The same with the router's clock read anew in between ([`History::load`]).
pub(crate) const CLOCK_MS: i64 = 5_000;
/// A client not heard for this long may have left.
const IDLE_SECS: u32 = 30;

/// The average signal from `at_ms` on: a sum, and of how many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Signal {
    at_ms: i64,
    sum: i32,
    n: i32,
}

/// One stay at one Wi-Fi network of one access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stay {
    pub ap: Mac,
    pub ssid: String,
    /// As [`Wifi::band`].
    pub band: String,
    pub from_ms: i64,
    /// Last seen.
    pub to_ms: i64,
    /// How often it connected again meanwhile.
    pub again: u32,
    /// The weakest, dBm; 0: none was reported.
    pub worst: i32,
    signals: Vec<Signal>,
}

impl Stay {
    /// Since when, and the average in dBm.
    pub fn signals(&self) -> impl Iterator<Item = (i64, i32)> {
        self.signals.iter().map(|p| (p.at_ms, p.sum / p.n))
    }

    /// The average over the stay, `None` without a signal.
    pub fn signal(&self) -> Option<i32> {
        let (sum, n) = self.signals.iter().fold((0i64, 0i64), |(s, n), p| (s + i64::from(p.sum), n + i64::from(p.n)));
        sum.checked_div(n).and_then(|v| v.try_into().ok())
    }

    fn heard(&mut self, dbm: i32, now: i64) {
        // What radio signals are; anything else is no signal.
        if !(-120..0).contains(&dbm) {
            return;
        }
        self.worst = self.worst.min(dbm);
        match self.signals.last_mut() {
            Some(p) if now - p.at_ms < STEP_MS => (p.sum, p.n) = (p.sum + dbm, p.n + 1),
            _ => self.signals.push(Signal { at_ms: now, sum: dbm, n: 1 }),
        }
    }

    fn same_place(&self, other: &Stay) -> bool {
        self.ap == other.ap && self.band == other.band && self.ssid == other.ssid
    }

    /// Nothing from before `since`, one value an hour from before `fine`.
    fn thin(&mut self, since: i64, fine: i64) {
        self.signals.retain(|p| p.at_ms >= since);
        self.signals.dedup_by(|p, before| {
            let one = p.at_ms < fine && p.at_ms.div_euclid(HOUR_MS) == before.at_ms.div_euclid(HOUR_MS);
            if one {
                (before.sum, before.n) = (before.sum + p.sum, before.n + p.n);
            }
            one
        });
    }
}

/// One client: its stays, never empty, the last one last.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Track {
    stays: Vec<Stay>,
    /// When it last connected, as far as known.
    start_ms: i64,
}

#[derive(Clone, Debug)]
pub struct History {
    clients: BTreeMap<Mac, Track>,
    keep_ms: i64,
    /// When the signals were last thinned out.
    thin_ms: i64,
}

impl Default for History {
    fn default() -> Self {
        Self { clients: BTreeMap::new(), keep_ms: DAY_MS, thin_ms: 0 }
    }
}

impl History {
    /// How long a stay is kept after its end; what is older goes now.
    /// Whether something went.
    pub fn keep(&mut self, days: u32, now_ms: u64) -> bool {
        self.keep_ms = i64::from(days.clamp(1, MAX_DAYS)) * DAY_MS;
        self.prune(now_ms.cast_signed())
    }

    fn prune(&mut self, now: i64) -> bool {
        let count = |h: &Self| h.clients.values().map(|t| t.stays.len()).sum::<usize>();
        let before = count(self);
        let since = now - self.keep_ms;
        let thin = now - self.thin_ms >= STEP_MS;
        if thin {
            self.thin_ms = now;
        }
        self.clients.retain(|_, t| {
            t.stays.retain(|s| s.to_ms >= since);
            if thin {
                t.stays.iter_mut().for_each(|s| s.thin(since, now - DAY_MS));
            }
            !t.stays.is_empty()
        });
        count(self) != before
    }

    fn drop_oldest(&mut self) {
        let last = |t: &Track| t.stays.last().map(|s| s.to_ms);
        if let Some(m) = self.clients.iter().min_by_key(|(_, t)| last(t)).map(|(m, _)| *m) {
            self.clients.remove(&m);
        }
    }

    /// What an access point just reported, not a list of an earlier report.
    pub fn note(&mut self, ap: Mac, wifis: &[Wifi], now_ms: u64) {
        let now = now_ms.cast_signed();
        self.prune(now);
        let since = now - self.keep_ms;
        for (w, c) in wifis.iter().filter(|w| w.usage == "user").flat_map(|w| w.clients.iter().map(move |c| (w, c))) {
            if c.mac == [0; 6] || c.mac[0] & 1 != 0 {
                continue;
            }
            if !self.clients.contains_key(&c.mac) && self.clients.len() >= MAX_CLIENTS {
                self.drop_oldest();
            }
            let start = c.uptime_secs.map_or(now, |s| now - i64::from(s) * 1000);
            let t = self.clients.entry(c.mac).or_default();
            let later = start > t.start_ms + JITTER_MS;
            if let Some(last) = t.stays.last_mut() {
                let here = last.ap == ap && last.band == w.band && last.ssid == w.ssid;
                let quiet = now - last.to_ms;
                // One connection all the time, also if the access point was silent.
                if here && (quiet <= GAP_MS || !later) {
                    if later && c.uptime_secs.is_some() {
                        (last.again, t.start_ms) = (last.again.saturating_add(1), start);
                    }
                    last.to_ms = now;
                    last.heard(c.signal, now);
                    continue;
                }
                // It connected elsewhere since: an old entry. Unless nobody
                // else has seen it for a while, and this one hears it.
                if !later && (quiet <= ON_MS || c.idle_secs >= IDLE_SECS) {
                    continue;
                }
                // The other one listed it for longer than it was there.
                let end = start.clamp(last.from_ms, last.to_ms);
                last.to_ms = end;
                last.signals.retain(|p| p.at_ms <= end);
            }
            // Its end can be long ago now.
            t.stays.retain(|s| s.to_ms >= since);
            let from_ms = t.stays.last().map_or(start, |s| start.max(s.to_ms));
            let mut stay = Stay { ap, ssid: w.ssid.clone(), band: w.band.clone(), from_ms, to_ms: now, again: 0, worst: 0, signals: Vec::new() };
            stay.heard(c.signal, now);
            if t.stays.len() >= MAX_STAYS {
                t.stays.remove(0);
            }
            t.stays.push(stay);
            t.start_ms = start;
        }
    }

    /// All clients with their stays, the last one last.
    pub fn clients(&self) -> impl Iterator<Item = (Mac, &[Stay])> {
        self.clients.iter().map(|(m, t)| (*m, &t.stays[..]))
    }

    pub fn client(&self, mac: Mac) -> Option<&[Stay]> {
        self.clients.get(&mac).map(|t| &t.stays[..])
    }

    pub fn clear(&mut self) {
        self.clients.clear();
    }
}

// ---- On the disk -------------------------------------------------------------
//
// u16 places    each: ap[6], str ssid, str band
// u16 clients   each: mac[6], u32 connected, u16 stays, each:
//                 u16 place, u32 from, u32 to, u16 again, i8 worst,
//                 u16 signals, each: u32 at, i8 average, u8 of how many (at most 255)
//
// `str` = u8 length, UTF-8; numbers little endian; times in Unix seconds.

/// The payload's version (in the record around it).
pub const VERSION: u32 = 1;
/// Room for [`History::save`] on the disk; what does not fit is of the
/// clients not seen for longest.
pub const MAX_BYTES: usize = 2 * 1024 * 1024 - 512;

pub(crate) fn put_str(out: &mut Vec<u8>, s: &str) {
    let n = (0..=s.len().min(255)).rev().find(|&i| s.is_char_boundary(i)).unwrap_or(0);
    out.push(n as u8);
    out.extend_from_slice(&s.as_bytes()[..n]);
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(a)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }
    /// A time, by the clock here.
    pub(crate) fn time(&mut self, unix_ms: i64) -> Option<i64> {
        self.array().map(|b| i64::from(u32::from_le_bytes(b)) * 1000 - unix_ms)
    }
    pub(crate) fn str(&mut self) -> Option<String> {
        let n = self.u8()?;
        core::str::from_utf8(self.take(n.into())?).ok().map(String::from)
    }
}

impl History {
    /// All of it, or `None`: there is nothing. `started_ms`: the Unix time of
    /// the router's start.
    pub fn save(&self, started_ms: i64) -> Option<Vec<u8>> {
        let mut order: Vec<(&Mac, &Track)> = self.clients.iter().collect();
        order.sort_by_key(|(_, t)| core::cmp::Reverse(t.stays.last().map(|s| s.to_ms)));
        let secs = |ms: i64| u32::try_from((ms.saturating_add(started_ms)).div_euclid(1000).max(0)).unwrap_or(u32::MAX).to_le_bytes();
        let mut places: Vec<(Mac, &str, &str)> = Vec::new();
        let (mut head, mut body, mut clients) = (Vec::new(), Vec::new(), 0u16);
        for (mac, t) in order {
            let (heads, known, start) = (head.len(), places.len(), body.len());
            body.extend_from_slice(mac);
            body.extend_from_slice(&secs(t.start_ms));
            body.extend_from_slice(&(t.stays.len() as u16).to_le_bytes());
            for s in &t.stays {
                let place = (s.ap, s.ssid.as_str(), s.band.as_str());
                let i = places.iter().position(|p| *p == place).unwrap_or_else(|| {
                    head.extend_from_slice(&s.ap);
                    put_str(&mut head, &s.ssid);
                    put_str(&mut head, &s.band);
                    places.push(place);
                    places.len() - 1
                });
                body.extend_from_slice(&(i as u16).to_le_bytes());
                body.extend_from_slice(&secs(s.from_ms));
                body.extend_from_slice(&secs(s.to_ms));
                body.extend_from_slice(&u16::try_from(s.again).unwrap_or(u16::MAX).to_le_bytes());
                body.push((s.worst as i8).cast_unsigned());
                body.extend_from_slice(&(s.signals.len() as u16).to_le_bytes());
                for p in &s.signals {
                    body.extend_from_slice(&secs(p.at_ms));
                    body.extend([((p.sum / p.n) as i8).cast_unsigned(), p.n.min(255) as u8]);
                }
            }
            if 4 + head.len() + body.len() > MAX_BYTES || places.len() > usize::from(u16::MAX) {
                head.truncate(heads);
                places.truncate(known);
                body.truncate(start);
                break;
            }
            clients += 1;
        }
        if clients == 0 {
            return None;
        }
        Some([&(places.len() as u16).to_le_bytes()[..], &head, &clients.to_le_bytes(), &body].concat())
    }

    /// Reads all or nothing.
    fn read(bytes: &[u8], started_ms: i64) -> Option<BTreeMap<Mac, Track>> {
        let mut r = Reader(bytes);
        let places: Vec<(Mac, String, String)> = (0..r.u16()?).map(|_| Some((r.array()?, r.str()?, r.str()?))).collect::<Option<_>>()?;
        let mut clients = BTreeMap::new();
        for _ in 0..r.u16()? {
            let (mac, start_ms) = (r.array::<6>()?, r.time(started_ms)?);
            let mut stays: Vec<Stay> = Vec::new();
            for _ in 0..r.u16()? {
                let (ap, ssid, band) = places.get(usize::from(r.u16()?))?.clone();
                let (from_ms, to_ms) = (r.time(started_ms)?, r.time(started_ms)?);
                let (again, worst) = (r.u16()?.into(), i32::from(r.u8()?.cast_signed()));
                let mut signals: Vec<Signal> = Vec::new();
                for _ in 0..r.u16()? {
                    let (at_ms, dbm, n) = (r.time(started_ms)?, i32::from(r.u8()?.cast_signed()), i32::from(r.u8()?));
                    if !(-120..0).contains(&dbm) || n == 0 || signals.last().is_some_and(|p| p.at_ms > at_ms) {
                        return None;
                    }
                    signals.push(Signal { at_ms, sum: dbm * n, n });
                }
                if from_ms > to_ms || !(-120..=0).contains(&worst) || stays.last().is_some_and(|s| s.to_ms > from_ms) {
                    return None;
                }
                stays.push(Stay { ap, ssid, band, from_ms, to_ms, again, worst, signals });
            }
            if stays.is_empty() || stays.len() > MAX_STAYS || clients.insert(mac, Track { stays, start_ms }).is_some() {
                return None;
            }
        }
        (r.0.is_empty() && clients.len() <= MAX_CLIENTS).then_some(clients)
    }

    /// Adds what [`Self::save`] gave before a restart to what was seen since.
    /// `None`: it does not read, nothing changed. Else how many clients.
    pub fn load(&mut self, bytes: &[u8], started_ms: i64, now_ms: u64) -> Option<usize> {
        let now = now_ms.cast_signed();
        let mut old = Self::read(bytes, started_ms)?;
        // From the future: the clock was wrong, then or now.
        old.retain(|_, t| t.stays.last().is_some_and(|s| s.to_ms <= now + CLOCK_MS) && t.start_ms <= now + CLOCK_MS);
        let n = old.len();
        for (mac, mut t) in old {
            // The clock may be read a little differently now.
            t.start_ms += CLOCK_MS;
            for s in &mut t.stays {
                (s.from_ms, s.to_ms) = (s.from_ms.min(now), s.to_ms.min(now));
                s.signals.retain(|p| p.at_ms <= now);
            }
            if let Some(new) = self.clients.remove(&mac) {
                let mut since = new.stays.into_iter();
                let Some(mut first) = since.next() else { continue };
                // Later than what came after it: the clock was wrong.
                t.stays.retain(|s| s.from_ms <= first.to_ms);
                if let Some(last) = t.stays.last_mut() {
                    if last.same_place(&first) && first.from_ms <= last.to_ms + GAP_MS {
                        // It stayed there while the router restarted.
                        let again = u32::from(new.start_ms > t.start_ms + JITTER_MS);
                        last.again = last.again.saturating_add(first.again).saturating_add(again);
                        last.worst = last.worst.min(first.worst);
                        last.to_ms = first.to_ms;
                        let end = last.signals.last().map(|p| p.at_ms);
                        last.signals.extend(first.signals.into_iter().filter(|p| end.is_none_or(|e| p.at_ms >= e)));
                    } else {
                        last.to_ms = first.from_ms.clamp(last.from_ms, last.to_ms);
                        first.from_ms = first.from_ms.max(last.to_ms);
                        t.stays.push(first);
                    }
                } else {
                    t.stays.push(first);
                }
                t.stays.extend(since);
                t.stays.drain(..t.stays.len().saturating_sub(MAX_STAYS));
                t.start_ms = new.start_ms;
            }
            self.clients.insert(mac, t);
        }
        while self.clients.len() > MAX_CLIENTS {
            self.drop_oldest();
        }
        self.prune(now);
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use unifi_proto::report::Client;

    const DAY: u64 = DAY_MS as u64;
    const PHONE: Mac = [2, 0, 0, 0, 1, 1];
    const A: Mac = [2, 0, 0, 0, 0, 1];
    const B: Mac = [2, 0, 0, 0, 0, 2];

    /// Connected for `up` seconds, heard `idle` seconds ago.
    fn wifi(band: &str, up: u32, idle: u32, signal: i32) -> Vec<Wifi> {
        let c = Client { mac: PHONE, signal, uptime_secs: Some(up), idle_secs: idle, ..Client::default() };
        vec![Wifi { ssid: "Home".into(), band: band.into(), usage: "user".into(), clients: vec![c], ..Wifi::default() }]
    }

    fn stays(h: &History) -> Vec<(Mac, &str, i64, i64)> {
        h.client(PHONE).unwrap_or_default().iter().map(|s| (s.ap, s.band.as_str(), s.from_ms / 1000, s.to_ms / 1000)).collect()
    }

    #[test]
    fn a_move_is_seen_once_and_at_its_time() {
        let mut h = History::default();
        // Connected before the router started.
        h.note(A, &wifi("na", 500, 0, -60), 100_000);
        h.note(A, &wifi("na", 600, 0, -80), 200_000);
        assert_eq!(stays(&h), [(A, "na", -400, 200)]);
        // At B since 205, while A lists it for minutes more.
        h.note(A, &wifi("na", 610, 5, -80), 210_000);
        h.note(B, &wifi("na", 6, 0, -50), 211_000);
        for t in (220..500).step_by(10) {
            h.note(A, &wifi("na", 400 + t, t - 205, -80), u64::from(t) * 1000);
            h.note(B, &wifi("na", t - 204, 0, -50), u64::from(t) * 1000 + 1000);
        }
        assert_eq!(stays(&h), [(A, "na", -400, 205), (B, "na", 205, 491)]);
        let s = h.client(PHONE).unwrap();
        assert_eq!((s[0].signal(), s[0].worst, s[1].signal(), s[1].worst), (Some(-73), -80, Some(-50), -50));
        // It leaves both, A still lists it: it did not go back.
        h.note(A, &wifi("na", 1400, 795, -80), 1_000_000);
        assert_eq!(stays(&h).len(), 2);
        // Now it does.
        h.note(A, &wifi("na", 2, 0, -70), 1_010_000);
        assert_eq!(stays(&h)[2], (A, "na", 1008, 1010));
    }

    #[test]
    fn a_new_connection_at_the_same_place_is_the_same_stay() {
        let mut h = History::default();
        h.note(A, &wifi("na", 10, 0, -60), 100_000);
        h.note(A, &wifi("na", 21, 0, -60), 110_000); // the clocks differ a little
        assert_eq!(h.client(PHONE).unwrap()[0].again, 0);
        h.note(A, &wifi("na", 3, 0, -60), 120_000);
        assert_eq!((h.client(PHONE).unwrap()[0].again, stays(&h)), (1, vec![(A, "na", 90, 120)]));
        // The other band is another place; back after a long time, another stay.
        h.note(A, &wifi("ng", 1, 0, -60), 130_000);
        h.note(A, &wifi("ng", 5, 0, -60), 2_000_000);
        assert_eq!(stays(&h), [(A, "na", 90, 120), (A, "ng", 129, 130), (A, "ng", 1995, 2000)]);
    }

    #[test]
    fn without_a_connection_time_the_last_report_counts() {
        let (mut h, mut w) = (History::default(), wifi("na", 0, 0, 0));
        w[0].clients[0].uptime_secs = None;
        h.note(A, &w, 10_000);
        h.note(A, &w, 20_000);
        h.note(B, &w, 30_000);
        assert_eq!(stays(&h), [(A, "na", 10, 20), (B, "na", 30, 30)]);
        assert_eq!((h.client(PHONE).unwrap()[0].signal(), h.client(PHONE).unwrap()[0].again), (None, 0));
    }

    #[test]
    fn a_missed_start_is_found_later() {
        // Back at A within the seconds the clocks may differ by.
        let mut h = History::default();
        h.note(B, &wifi("na", 1, 0, -60), 10_000);
        h.note(A, &wifi("na", 0, 0, -60), 11_000);
        assert_eq!(stays(&h).len(), 1);
        h.note(A, &wifi("na", 60, 0, -60), 71_000);
        assert_eq!(stays(&h)[1].0, A);
    }

    #[test]
    fn an_access_point_that_was_silent_did_not_lose_its_clients() {
        let mut h = History::default();
        h.note(A, &wifi("na", 10, 0, -60), 100_000);
        h.note(A, &wifi("na", 3610, 0, -60), 3_700_000);
        assert_eq!(stays(&h), [(A, "na", 90, 3700)]);
        // Connected elsewhere since before the router started: what is known of
        // the place before ended then, so longer than a day ago.
        let mut h = History::default();
        h.note(A, &wifi("na", 200_000, 0, -60), 80_000_000);
        h.note(B, &wifi("na", 190_000, 0, -60), 160_000_000);
        assert_eq!(stays(&h), [(B, "na", -30_000, 160_000)]);
    }

    #[test]
    fn bounded_and_forgotten_after_a_day() {
        let mut h = History::default();
        for i in 0..400u32 {
            let mut w = wifi("na", 1, 0, -60);
            w[0].clients[0].mac = [2, 1, 0, 0, i.to_be_bytes()[2], i.to_be_bytes()[3]];
            h.note(A, &w, 1000 + u64::from(i));
        }
        assert_eq!(h.clients().count(), MAX_CLIENTS);
        assert!(h.client([2, 1, 0, 0, 0, 0]).is_none() && h.client([2, 1, 0, 0, 1, 143]).is_some());
        // Moving all day: the last stays, and no more signals than fit a day.
        for i in 0..20_000u64 {
            h.note(if i / 30 % 2 == 0 { A } else { B }, &wifi("na", (i % 30) as u32 * 10, 0, -60), 10_000 + i * 10_000);
        }
        assert_eq!((h.clients().count(), h.client(PHONE).unwrap().len()), (1, 289));
        h.keep(30, 0);
        for i in 0..60_000u64 {
            h.note(if i / 30 % 2 == 0 { A } else { B }, &wifi("na", (i % 30) as u32 * 10, 0, -60), 210_000_000 + i * 10_000);
        }
        assert_eq!(h.client(PHONE).unwrap().len(), MAX_STAYS);
        assert!(h.keep(1, 810_000_000) && !h.keep(1, 810_000_000));
        for i in 0..40_000u64 {
            h.note(A, &wifi("na", i as u32 * 10, 0, -60), 900_000_000 + i * 10_000);
        }
        let s = h.client(PHONE).unwrap();
        assert!(s.len() == 1 && s[0].signals().count() <= 290, "{}", s[0].signals().count());
        h.note(A, &[], 900_000_000 + 400_000_000 + DAY);
        assert_eq!(h.clients().count(), 0);
        // Not clients: a mesh link, a group address, none.
        for (usage, mac) in [("downlink", PHONE), ("user", [1; 6]), ("user", [0; 6])] {
            let mut w = wifi("na", 1, 0, -60);
            (w[0].usage, w[0].clients[0].mac) = (usage.into(), mac);
            h.note(A, &w, 900_000_000);
        }
        assert_eq!(h.clients().count(), 0);
    }

    /// The Unix time of the router's start, and of the next one's.
    const BOOT: i64 = 1_700_000_000_123;

    #[test]
    fn a_month_is_kept_in_less_detail_and_survives_a_restart() {
        let mut h = History::default();
        h.keep(30, 0);
        let end = 40 * DAY / 1000;
        for t in (0..end).step_by(100) {
            h.note(if t / 86_400 % 2 == 0 { A } else { B }, &wifi("na", (t % 86_400) as u32, 0, -60), t * 1000);
        }
        let s = h.client(PHONE).unwrap();
        let points: usize = s.iter().map(|s| s.signals().count()).sum();
        assert!(s.len() == 31 && (29 * 24 + 280..30 * 24 + 330).contains(&points), "{} {points}", s.len());
        // Of the oldest only the end is left.
        assert!(s[1..].iter().all(|s| s.signal() == Some(-60)));
        let bytes = h.save(BOOT).unwrap();
        assert!(bytes.len() < 8_000, "{}", bytes.len());

        // 20 s later the router is back; the phone stayed connected at B.
        let boot = BOOT + (end as i64 - 100 + 20) * 1000;
        let up = (end % 86_400 + 86_400 - 100 + 20 + 30) as u32 % 86_400;
        for load_first in [true, false] {
            let mut n = History::default();
            n.keep(30, 0);
            if load_first {
                assert_eq!(n.load(&bytes, boot, 10_000), Some(1));
            }
            n.note(B, &wifi("na", up, 0, -70), 30_000);
            if !load_first {
                assert_eq!(n.load(&bytes, boot, 40_000), Some(1));
            }
            let m = n.client(PHONE).unwrap();
            // The first of its 31 days is too old now.
            assert_eq!((m.len(), m[29].again, m[29].to_ms, m[29].worst), (30, 0, 30_000, -70), "{load_first}");
            assert!((m[29].from_ms - (s[30].from_ms + BOOT - boot)).abs() <= 1000);
            // It moved meanwhile.
            n.note(A, &wifi("na", 5, 0, -50), 60_000);
            assert_eq!((n.client(PHONE).unwrap().len(), stays(&n)[30]), (31, (A, "na", 55, 60)));
        }
        // Moved while the router was away, noted before the clock was set.
        let mut n = History::default();
        n.keep(30, 0);
        n.note(A, &wifi("na", 35, 0, -50), 30_000);
        n.load(&bytes, boot, 40_000).unwrap();
        let m = n.client(PHONE).unwrap();
        assert_eq!((m.len(), m[29].ap, m[30].ap, m[29].to_ms <= m[30].from_ms), (31, B, A, true));
        // Kept for a day only from now on.
        n.keep(1, 40_000);
        assert_eq!(n.client(PHONE).unwrap().len(), 2);
    }

    #[test]
    fn what_does_not_read_changes_nothing() {
        let mut h = History::default();
        assert_eq!(h.save(BOOT), None);
        h.note(A, &wifi("na", 10, 0, -60), 100_000);
        h.note(B, &wifi("ng", 10, 0, -60), 200_000);
        let good = h.save(BOOT).unwrap();
        for i in 0..good.len() {
            assert_eq!(History::default().load(&good[..i], BOOT, 200_000), None, "{i}");
        }
        assert_eq!(History::default().load(&[&good[..], &[0]].concat(), BOOT, 200_000), None);
        let mut n = History::default();
        assert_eq!(n.load(&good, BOOT, 200_000), Some(1));
        assert_eq!(n.save(BOOT).unwrap().len(), good.len());
        // The clock went back a year: from the future, not used.
        assert_eq!(History::default().load(&good, BOOT - 365 * DAY_MS, 200_000), Some(0));
    }

    #[test]
    fn as_much_as_fits_of_the_clients_seen_last() {
        let mut h = History::default();
        h.keep(31, 0);
        // All of them move every hour; the last one was seen last.
        let mut all = wifi("na", 0, 0, -60);
        let one = all[0].clients[0].clone();
        all[0].clients = (0..=255).map(|c| Client { mac: [2, 1, 0, 0, 0, c], ..one.clone() }).collect();
        let mut last = wifi("na", 0, 0, -60);
        last[0].clients[0].mac = [2, 1, 0, 0, 0, 255];
        for i in 0..MAX_STAYS as u64 {
            let ap = [2, 0, 0, 0, 0, (i % 2) as u8];
            h.note(ap, &all, (i + 1) * 3_600_000);
            h.note(ap, &last, (i + 1) * 3_600_000 + 10_000);
        }
        let bytes = h.save(BOOT).unwrap();
        assert!((MAX_BYTES / 2..=MAX_BYTES).contains(&bytes.len()), "{}", bytes.len());
        let mut n = History::default();
        n.keep(31, 0);
        let kept = n.load(&bytes, BOOT, 2_000_000_000).unwrap();
        assert!(kept < MAX_CLIENTS && n.client([2, 1, 0, 0, 0, 255]).is_some() && n.client([2, 1, 0, 0, 0, 254]).is_none(), "{kept}");
    }
}
