//! How much went through each device, its ports and its Wi-Fi networks: in
//! steps of 5 minutes for a day, in hours for longer. From [`crate::speed`],
//! so what nobody reported (the device or the router was off, a counter
//! started anew) is a gap, not a zero.
//!
//! Times as in [`crate::history`]: milliseconds since the router's start.

use crate::air::Band;
use crate::history::{CLOCK_MS, Reader, put_str};
use crate::speed::{Rate, Speeds};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use unifi_proto::{Mac, Report};

const DAY_MS: i64 = 24 * 3_600_000;
/// Of a step in [`Flows::fine`] and in [`Flows::hours`].
pub const FINE_MS: i64 = 300_000;
pub const HOUR_MS: i64 = 3_600_000;
const MAX_DAYS: u32 = 31;
/// Steps kept: as many as start in that time.
pub const MAX_FINE: usize = (DAY_MS / FINE_MS) as usize + 1;
pub const MAX_HOURS: usize = MAX_DAYS as usize * 24 + 1;
/// Most ports, networks and devices; no new ones after that until one is too
/// old.
pub const MAX_SERIES: usize = 128;

/// What it went through.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Of {
    /// A switch without its port to the router, an access point's radios.
    All,
    Port(u8),
    Wifi(Band, String),
    /// Access points that hang on this one.
    Mesh(Band),
}

impl Of {
    /// Its name in the API.
    pub fn id(&self) -> String {
        match self {
            Of::All => "all".into(),
            Of::Port(n) => format!("{n}"),
            Of::Wifi(b, ssid) => format!("{} {ssid}", b.name()),
            Of::Mesh(b) => format!("mesh {}", b.name()),
        }
    }
}

/// From `at_ms` on, for `ms` of the step; bytes away from the router (down)
/// and towards it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub at_ms: i64,
    /// So long it was measured.
    pub ms: u64,
    down: u64,
    up: u64,
    /// The highest between two reports, bytes per second.
    peak_down: u32,
    peak_up: u32,
}

impl Step {
    /// Bits per second on average, down and up.
    pub fn bps(&self) -> (u64, u64) {
        let of = |bytes: u64| (u128::from(bytes) * 8000 / u128::from(self.ms.max(1))) as u64;
        (of(self.down), of(self.up))
    }

    pub fn peak(&self) -> (u64, u64) {
        (u64::from(self.peak_down) * 8, u64::from(self.peak_up) * 8)
    }

    fn add(&mut self, o: &Step) {
        self.ms += o.ms;
        (self.down, self.up) = (self.down.saturating_add(o.down), self.up.saturating_add(o.up));
        (self.peak_down, self.peak_up) = (self.peak_down.max(o.peak_down), self.peak_up.max(o.peak_up));
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Series {
    fine: Vec<Step>,
    hours: Vec<Step>,
}

/// To the step it belongs to, or a new one.
fn push(steps: &mut Vec<Step>, new: &Step, len: i64) {
    match steps.last_mut() {
        Some(s) if new.at_ms - s.at_ms < len => s.add(new),
        _ => steps.push(*new),
    }
}

impl Series {
    fn trim(&mut self, days: u32, now: i64) {
        self.fine.retain(|s| now - s.at_ms < DAY_MS);
        self.hours.retain(|s| now - s.at_ms < i64::from(days) * DAY_MS);
        self.fine.drain(..self.fine.len().saturating_sub(MAX_FINE));
        self.hours.drain(..self.hours.len().saturating_sub(MAX_HOURS));
    }
}

#[derive(Clone, Debug)]
pub struct Flows {
    series: BTreeMap<(Mac, Of), Series>,
    days: u32,
}

impl Default for Flows {
    fn default() -> Self {
        Self { series: BTreeMap::new(), days: MAX_DAYS }
    }
}

impl Flows {
    /// A device just reported (`r`, the speeds from it). Whether that was
    /// anything to keep.
    pub fn note(&mut self, dev: Mac, r: &Report, speeds: &Speeds, now_ms: u64) -> bool {
        let Some(gap) = speeds.just(now_ms) else { return false };
        let sum = |a: Option<Rate>, b: Rate| {
            let a = a.unwrap_or_default();
            Some(Rate { rx: a.rx.saturating_add(b.rx), tx: a.tx.saturating_add(b.tx) })
        };
        let mut all = None;
        let mut new = Vec::new();
        // Without a port to the router down and up are not known.
        let uplink = r.ports.iter().any(|p| p.uplink);
        for p in r.ports.iter().filter(|p| p.up) {
            let Some(rate) = speeds.port(p.idx, now_ms) else { continue };
            if p.uplink {
                // Nothing else has a link: that is a zero.
                all = all.or_else(|| Some(Rate::default()));
                new.push((Of::Port(p.idx), Rate { rx: rate.tx, tx: rate.rx }));
            } else {
                new.push((Of::Port(p.idx), rate));
                all = if uplink { sum(all, rate) } else { all };
            }
        }
        // An access point's own port carries what its radios do.
        let radios = r.wifis.iter().filter(|w| w.up && w.usage != "uplink");
        let rates: Vec<_> = radios.filter_map(|w| Some((w, speeds.wifi(w, now_ms)?))).collect();
        if !rates.is_empty() {
            all = None;
        }
        for (w, rate) in rates {
            all = sum(all, rate);
            let Some(band) = Band::ALL.into_iter().find(|b| b.name() == w.band) else { continue };
            new.push((if w.usage == "downlink" { Of::Mesh(band) } else { Of::Wifi(band, w.ssid.chars().take(32).collect()) }, rate));
        }
        new.extend(all.map(|a| (Of::All, a)));
        let some = !new.is_empty();
        for (of, rate) in new {
            self.add((dev, of), rate, gap, now_ms.cast_signed());
        }
        some
    }

    /// `rate`: received and sent by the device, sent is down.
    fn add(&mut self, key: (Mac, Of), rate: Rate, gap: u64, now: i64) {
        if self.series.len() >= MAX_SERIES && !self.series.contains_key(&key) {
            self.prune(now);
            if self.series.len() >= MAX_SERIES {
                return;
            }
        }
        let bytes = |bps: u64| (u128::from(bps) * u128::from(gap) / 8000) as u64;
        let peak = |bps: u64| u32::try_from(bps / 8).unwrap_or(u32::MAX);
        let new = Step {
            at_ms: now - gap.cast_signed(),
            ms: gap,
            down: bytes(rate.tx),
            up: bytes(rate.rx),
            peak_down: peak(rate.tx),
            peak_up: peak(rate.rx),
        };
        let days = self.days;
        let s = self.series.entry(key).or_default();
        push(&mut s.fine, &new, FINE_MS);
        push(&mut s.hours, &new, HOUR_MS);
        s.trim(days, now);
    }

    fn prune(&mut self, now: i64) {
        let days = self.days;
        self.series.retain(|_, s| {
            s.trim(days, now);
            !s.hours.is_empty()
        });
    }

    /// Forgets what is older than so many days, at least one. Whether there
    /// was any.
    pub fn keep(&mut self, days: u32, now_ms: u64) -> bool {
        self.days = days.clamp(1, MAX_DAYS);
        let count = |f: &Self| f.series.values().map(|s| s.hours.len()).sum::<usize>();
        let before = count(self);
        self.prune(now_ms.cast_signed());
        count(self) != before
    }

    pub fn clear(&mut self) {
        self.series.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    /// What is known of a device.
    pub fn of(&self, dev: Mac) -> impl Iterator<Item = &Of> {
        self.series.keys().filter(move |k| k.0 == dev).map(|k| &k.1)
    }

    /// A day in steps of 5 minutes, or all in hours; the last one last.
    pub fn steps(&self, dev: Mac, id: &str, fine: bool) -> &[Step] {
        let s = self.series.iter().find(|(k, _)| k.0 == dev && k.1.id() == id);
        s.map_or(&[], |(_, s)| if fine { &s.fine } else { &s.hours })
    }

    pub fn series(&self) -> impl Iterator<Item = (&Of, &[Step], &[Step])> {
        self.series.iter().map(|((_, of), s)| (of, s.fine.as_slice(), s.hours.as_slice()))
    }
}

// ---- On the disk -------------------------------------------------------------
//
// u16 series, each: device[6], u8 what (0 all, 1 port, 2 Wi-Fi, 3 mesh),
//   u8 port or band (0 = 2.4, 1 = 5, 2 = 6 GHz), str name,
//   u16 steps of 5 minutes, then u16 hours, each:
//     u32 at, u16 seconds measured, 4 x u32 bytes per second:
//     average down, up, highest down, up
//
// `str` = u8 length, UTF-8; numbers little endian; times in Unix seconds.

pub const VERSION: u32 = 1;
const STEP_BYTES: usize = 22;
/// The most [`Flows::save`] gives: a name has 32 characters.
pub const MAX_BYTES: usize = 2 + MAX_SERIES * (6 + 2 + 1 + 128 + 4 + (MAX_FINE + MAX_HOURS) * STEP_BYTES);

fn put_steps(out: &mut Vec<u8>, steps: &[Step], started_ms: i64) {
    out.extend_from_slice(&(steps.len() as u16).to_le_bytes());
    for s in steps {
        let at = s.at_ms.saturating_add(started_ms).div_euclid(1000).max(0);
        out.extend_from_slice(&u32::try_from(at).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&u16::try_from(s.ms.div_ceil(1000)).unwrap_or(u16::MAX).to_le_bytes());
        let (down, up) = s.bps();
        let of = |bps: u64| u32::try_from(bps / 8).unwrap_or(u32::MAX);
        for v in [of(down), of(up), s.peak_down, s.peak_up] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

fn read_steps(r: &mut Reader<'_>, started_ms: i64, max: usize) -> Option<Vec<Step>> {
    let n = usize::from(r.u16()?);
    if n > max {
        return None;
    }
    let mut steps: Vec<Step> = Vec::new();
    for _ in 0..n {
        let at_ms = r.time(started_ms)?;
        let secs = u64::from(r.u16()?);
        let mut v = [0; 4];
        for v in &mut v {
            *v = u32::from_le_bytes(r.array()?);
        }
        if secs == 0 || steps.last().is_some_and(|s| s.at_ms > at_ms) {
            return None;
        }
        steps.push(Step { at_ms, ms: secs * 1000, down: u64::from(v[0]) * secs, up: u64::from(v[1]) * secs, peak_down: v[2], peak_up: v[3] });
    }
    Some(steps)
}

impl Flows {
    /// All of it, or `None`: there is nothing. `started_ms`: the Unix time of
    /// the router's start.
    pub fn save(&self, started_ms: i64) -> Option<Vec<u8>> {
        if self.series.is_empty() {
            return None;
        }
        let steps: usize = self.series.values().map(|s| s.fine.len() + s.hours.len()).sum();
        let mut out = Vec::with_capacity(2 + self.series.len() * 48 + steps * STEP_BYTES);
        out.extend_from_slice(&(self.series.len() as u16).to_le_bytes());
        for ((dev, of), s) in &self.series {
            out.extend_from_slice(dev);
            let (what, n, name) = match of {
                Of::All => (0, 0, ""),
                Of::Port(n) => (1, *n, ""),
                Of::Wifi(b, ssid) => (2, *b as u8, ssid.as_str()),
                Of::Mesh(b) => (3, *b as u8, ""),
            };
            out.extend([what, n]);
            put_str(&mut out, name);
            put_steps(&mut out, &s.fine, started_ms);
            put_steps(&mut out, &s.hours, started_ms);
        }
        Some(out)
    }

    /// Reads all or nothing.
    fn read(bytes: &[u8], started_ms: i64) -> Option<BTreeMap<(Mac, Of), Series>> {
        let mut r = Reader(bytes);
        let mut all = BTreeMap::new();
        for _ in 0..r.u16()? {
            let dev = r.array::<6>()?;
            let [what, n] = r.array()?;
            let name = r.str()?;
            let band = || Band::ALL.get(usize::from(n)).copied();
            let of = match what {
                0 => Of::All,
                1 => Of::Port(n),
                2 if name.chars().count() <= 32 => Of::Wifi(band()?, name),
                3 => Of::Mesh(band()?),
                _ => return None,
            };
            let s = Series { fine: read_steps(&mut r, started_ms, MAX_FINE)?, hours: read_steps(&mut r, started_ms, MAX_HOURS)? };
            if all.insert((dev, of), s).is_some() {
                return None;
            }
        }
        (r.0.is_empty() && all.len() <= MAX_SERIES).then_some(all)
    }

    /// Adds what [`Self::save`] gave before a restart to what was seen since.
    /// `None`: it does not read, nothing changed. Else how many series.
    pub fn load(&mut self, bytes: &[u8], started_ms: i64, now_ms: u64) -> Option<usize> {
        let now = now_ms.cast_signed();
        let old = Self::read(bytes, started_ms)?;
        let count = old.len();
        for (key, mut s) in old {
            let new = self.series.remove(&key).unwrap_or_default();
            for (old, new, len) in [(&mut s.fine, new.fine, FINE_MS), (&mut s.hours, new.hours, HOUR_MS)] {
                // Later than what came after it: the clock was wrong, then or now.
                let end = new.first().map_or(now, |s| s.at_ms) + CLOCK_MS;
                old.retain(|s| s.at_ms <= end);
                for s in old.iter_mut() {
                    s.at_ms = s.at_ms.min(end - CLOCK_MS);
                }
                for s in new {
                    push(old, &s, len);
                }
            }
            self.series.insert(key, s);
        }
        self.prune(now);
        while self.series.len() > MAX_SERIES {
            self.series.pop_last();
        }
        Some(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use unifi_proto::report::{Port, Wifi};

    const DEV: Mac = [2, 0, 0, 0, 0, 1];
    const MB: u64 = 1_250_000;

    /// Port 1 goes to the router: counters of ports 1, 2 and 3, (rx, tx).
    fn switch(c: [(u64, u64); 3]) -> Report {
        let port = |(i, (rx_bytes, tx_bytes)): (usize, (u64, u64))| Port { idx: i as u8 + 1, up: true, uplink: i == 0, rx_bytes, tx_bytes, ..Port::default() };
        Report { ports: c.into_iter().enumerate().map(port).collect(), ..Report::default() }
    }

    /// A report every 10 s from `from` on: so many Mbit/s down through port 2.
    fn run(f: &mut Flows, from: u64, mbits: &[u64]) -> u64 {
        let (mut s, mut n) = (Speeds::default(), 0);
        s.heard(&switch([(0, 0); 3]), from);
        for (i, m) in mbits.iter().enumerate() {
            n += m * MB;
            let (r, t) = (switch([(n, 0), (0, n), (0, 0)]), from + 10_000 * (i as u64 + 1));
            s.heard(&r, t);
            assert!(f.note(DEV, &r, &s, t));
        }
        from + 10_000 * mbits.len() as u64
    }

    #[test]
    fn a_switch() {
        let mut f = Flows::default();
        let now = run(&mut f, 100_000, &[&[80][..], &[0; 59]].concat());
        assert_eq!(f.of(DEV).map(Of::id).collect::<Vec<_>>(), ["all", "1", "2", "3"]);
        for id in ["all", "1", "2"] {
            let s = f.steps(DEV, id, true);
            assert_eq!(s.len(), 2, "10 minutes");
            assert_eq!((s[0].at_ms, s[0].ms, s[0].peak()), (100_000, 300_000, (80_000_000, 0)), "{id}");
            // 80 for 10 s of 300.
            assert_eq!((s[0].bps(), s[1].bps(), s[1].peak()), ((2_666_666, 0), (0, 0), (0, 0)), "{id}");
            let h = f.steps(DEV, id, false);
            assert_eq!((h.len(), h[0].ms, h[0].bps()), (1, 600_000, (1_333_333, 0)));
        }
        assert_eq!(f.steps(DEV, "3", true)[0].peak(), (0, 0), "nothing: a zero, no gap");
        assert!(f.steps(DEV, "4", true).is_empty() && f.steps([9; 6], "all", true).is_empty());
        // Only the port to the router has a link: nothing goes on, a zero.
        let (mut g, mut s) = (Flows::default(), Speeds::default());
        for t in [10_000, 20_000] {
            let mut r = switch([(t * 1000, 0), (0, 0), (0, 0)]);
            r.ports.iter_mut().for_each(|p| p.up = p.uplink);
            s.heard(&r, t);
            g.note(DEV, &r, &s, t);
        }
        assert_eq!((g.of(DEV).count(), g.steps(DEV, "all", true)[0].peak(), g.steps(DEV, "1", true)[0].peak()), (2, (0, 0), (8_000_000, 0)));
        // Not twice from one report, nothing from the one after a silence.
        let r = switch([(0, 0); 3]);
        let mut s = Speeds::default();
        s.heard(&r, now);
        assert!(!f.note(DEV, &r, &s, now));
        s.heard(&r, now + 10_000);
        assert!(f.note(DEV, &r, &s, now + 10_000) && !f.note(DEV, &r, &s, now + 10_001));
        s.heard(&r, now + 100_000);
        assert!(!f.note(DEV, &r, &s, now + 100_000));
    }

    #[test]
    fn an_access_point() {
        let wifi = |usage: &str, ssid: &str, n: u64| Wifi { usage: usage.into(), ssid: ssid.into(), band: "na".into(), up: true, tx_bytes: n * MB, bssid: [n as u8; 6], ..Wifi::default() };
        let r = |k: u64| {
            let mut r = switch([(k * 50 * MB, 0), (0, 0), (0, 0)]);
            r.wifis = [("user", "Home", 1), ("user", "Guests", 2), ("downlink", "x", 4), ("uplink", "x", 8)].map(|(u, s, n)| Wifi { tx_bytes: k * n * MB, ..wifi(u, s, n) }).into();
            r
        };
        let (mut f, mut s) = (Flows::default(), Speeds::default());
        s.heard(&r(0), 100_000);
        s.heard(&r(1), 110_000);
        f.note(DEV, &r(1), &s, 110_000);
        let got: Vec<_> = f.of(DEV).map(|o| (o.id(), f.steps(DEV, &o.id(), true)[0].bps().0 / 1_000_000)).collect();
        assert_eq!(got.iter().map(|g| (g.0.as_str(), g.1)).collect::<Vec<_>>(), [("all", 7), ("1", 50), ("2", 0), ("3", 0), ("na Guests", 2), ("na Home", 1), ("mesh na", 4)]);
    }

    #[test]
    fn kept_so_long() {
        let mut f = Flows::default();
        let (hour, day) = (HOUR_MS as u64, DAY_MS as u64);
        for h in 0..40 * 24 {
            run(&mut f, h * hour, &[1]);
        }
        let now = 40 * day;
        assert_eq!((f.steps(DEV, "2", true).len(), f.steps(DEV, "2", false).len()), (24, 31 * 24));
        assert!(f.keep(7, now) && !f.keep(7, now));
        assert_eq!(f.steps(DEV, "2", false).len(), 7 * 24 - 1);
        f.keep(0, now);
        assert_eq!(f.steps(DEV, "2", false).len(), 23, "a day in any case");
        assert!(f.keep(7, now + 8 * day) && f.is_empty());
    }

    #[test]
    fn over_a_restart() {
        const START: i64 = 1_700_000_000_000;
        let mut f = Flows::default();
        assert_eq!(f.save(START), None);
        let now = run(&mut f, 100_000, &[8; 45]);
        let saved = f.save(START).unwrap();
        // Two minutes later, with something seen before the clock was known.
        let started = START + now as i64 + 60_000;
        let mut g = Flows::default();
        let t = run(&mut g, 60_000, &[16; 3]);
        assert_eq!(g.load(&saved, started, t), Some(4));
        let (s, h) = (g.steps(DEV, "2", true), g.steps(DEV, "2", false));
        assert_eq!((s.len(), h.len()), (2, 1), "it goes on in the same step");
        assert_eq!((s[1].ms, s[1].peak().0, s[1].bps().0), (180_000, 16_000_000, 9_333_333));
        assert_eq!(h[0].ms, 480_000);
        // Saved again it reads the same.
        let mut again = Flows::default();
        again.load(&g.save(started).unwrap(), started, t);
        assert_eq!(again.save(started), g.save(started));
        // Damaged: refused, whatever was known stays.
        for bad in [&saved[..saved.len() - 1], &[&saved[..], &[0]].concat()[..], &[1, 0], &[]] {
            assert_eq!(g.load(bad, started, t), None);
        }
        assert_eq!(again.save(started), g.save(started));
        // The clock was a day ahead then: none of it.
        let mut late = Flows::default();
        late.load(&saved, started - DAY_MS, 60_000);
        assert!(late.is_empty());
    }

    #[test]
    fn no_more_than_fits() {
        let mut f = Flows::default();
        for d in 0..40 {
            let (mut s, r) = (Speeds::default(), switch([(0, 0); 3]));
            s.heard(&r, 0);
            s.heard(&r, 10_000);
            f.note([d; 6], &r, &s, 10_000);
        }
        assert_eq!(f.series.len(), MAX_SERIES);
        let full = Step { at_ms: 0, ms: u64::MAX, down: u64::MAX, up: u64::MAX, peak_down: u32::MAX, peak_up: u32::MAX };
        for s in f.series.values_mut() {
            *s = Series { fine: vec![full; MAX_FINE], hours: vec![full; MAX_HOURS] };
        }
        assert!(f.save(i64::MAX).unwrap().len() <= MAX_BYTES);
    }
}
