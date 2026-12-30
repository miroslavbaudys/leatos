//! Traffic per device (docs/traffic.md): how much of the internet traffic was
//! which device's, hour by hour. With whom it was is never kept.
//!
//! Sans-IO: the kernel (`net::traffic`) hands in who has which address
//! ([`Book::set_owners`]), what each connection carried since the last time
//! ([`Book::add`]) and the time ([`Book::tick`]). Everything is bounded; what
//! does not fit is counted under [`OTHER`], never lost.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod saved;
#[cfg(test)]
mod tests;

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Devices told apart; more share [`OTHER`].
pub const MAX_DEVICES: usize = 256;
/// The device "all others".
pub const OTHER: u16 = 0;
/// Rows of finished hours kept (12 bytes each); the oldest hours go first.
pub const MAX_ROWS: usize = 150_000;
/// Longest device name kept.
const NAME_MAX: usize = 63;

/// What a device is known by, however its addresses change.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Mac([u8; 6]),
    /// A WireGuard peer.
    Peer(String),
    /// No MAC known: behind another router, say.
    Addr(IpAddr),
}

impl core::fmt::Display for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Key::Mac(m) => write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]),
            Key::Peer(p) => f.write_str(p),
            Key::Addr(a) => write!(f, "{a}"),
        }
    }
}

/// Who has an address: from the leases, the neighbors and the peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub key: Key,
    /// Empty: none known.
    pub name: String,
    pub network: String,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub key: Key,
    pub name: String,
    pub network: String,
    /// The last hour it is in ([`Book::device`] reuses the slot after).
    last: u32,
}

/// A device's traffic in a finished hour, KiB (rounded up).
#[derive(Clone, Copy, Debug)]
struct Row {
    device: u16,
    down: u32,
    up: u32,
}

#[derive(Debug)]
struct Hour {
    /// Hours since 1970, UTC.
    hour: u32,
    rows: Box<[Row]>,
}

/// A period of [`Book::report`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    /// The last 24 hours, by the hour.
    Day,
    /// Today and the 6 days before, in quarters.
    Week,
    /// Today and the 29 days before.
    Month,
}

impl Range {
    /// (hours per step, steps).
    pub fn steps(self) -> (u32, u32) {
        match self {
            Self::Day => (1, 24),
            Self::Week => (6, 28),
            Self::Month => (24, 30),
        }
    }
}

/// A device's traffic in a step, bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub step: u16,
    pub device: u16,
    pub down: u64,
    pub up: u64,
}

pub struct Report {
    /// When step 0 began, seconds since 1970; `None` without a clock.
    pub start: Option<i64>,
    /// By step.
    pub cells: Vec<Cell>,
}

pub struct Book {
    /// Its device, and the network it is an address of.
    owners: BTreeMap<IpAddr, (u16, String)>,
    /// Slot [`OTHER`] is always `None`.
    devices: Vec<Option<Device>>,
    /// The hour being counted; `None` until the time is known.
    hour: Option<u32>,
    now: BTreeMap<u16, [u64; 2]>,
    /// Oldest first.
    hours: VecDeque<Hour>,
    rows: usize,
    /// Hours finished or forgotten since [`Book::take_changed`].
    changed: bool,
}

fn kib(b: u64) -> u32 {
    b.div_ceil(1024).min(u64::from(u32::MAX)) as u32
}

impl Default for Book {
    fn default() -> Self {
        Self::new()
    }
}

impl Book {
    pub fn new() -> Self {
        Self {
            owners: BTreeMap::new(),
            devices: alloc::vec![None],
            hour: None,
            now: BTreeMap::new(),
            hours: VecDeque::new(),
            rows: 0,
            changed: false,
        }
    }

    /// Who has which address now, replacing what was said before. A device
    /// known on several networks (a reservation or an old lease on another)
    /// stays on the one it was on; [`Self::add`] moves it.
    pub fn set_owners(&mut self, owners: impl IntoIterator<Item = (IpAddr, Owner)>) {
        self.owners.clear();
        for (ip, o) in owners {
            self.add_owner(ip, o);
        }
        let mut stays = alloc::vec![false; self.devices.len()];
        for (d, net) in self.owners.values() {
            let i = usize::from(*d);
            stays[i] |= self.devices[i].as_ref().is_some_and(|d| d.network == *net);
        }
        for (d, net) in self.owners.values() {
            let i = usize::from(*d);
            if !stays[i]
                && let Some(d) = self.devices[i].as_mut()
            {
                d.network.clone_from(net);
            }
        }
    }

    /// One more, until the next [`Self::set_owners`].
    pub fn add_owner(&mut self, ip: IpAddr, o: Owner) {
        let network = o.network.clone();
        let d = self.device(o);
        if d != OTHER {
            self.owners.insert(ip, (d, network));
        }
    }

    pub fn knows(&self, inside: IpAddr) -> bool {
        self.owners.contains_key(&inside)
    }

    /// The device's slot: its own, else a free one, else one that is in no
    /// hour kept, else [`OTHER`].
    fn device(&mut self, o: Owner) -> u16 {
        let last = self.hour.unwrap_or(u32::MAX);
        let mut name = o.name;
        if name.len() > NAME_MAX {
            let cut = (0..=NAME_MAX).rev().find(|&i| name.is_char_boundary(i)).unwrap_or(0);
            name.truncate(cut);
        }
        if let Some(i) = self.devices.iter().position(|d| d.as_ref().is_some_and(|d| d.key == o.key)) {
            if let Some(d) = self.devices[i].as_mut() {
                if !name.is_empty() {
                    d.name = name;
                }
                d.last = last;
            }
            return i as u16;
        }
        let new = Some(Device { key: o.key, name, network: o.network, last });
        if self.devices.len() < MAX_DEVICES {
            self.devices.push(new);
            return (self.devices.len() - 1) as u16;
        }
        // `u32::MAX` (no clock yet) is never older.
        let oldest = self.hours.front().map(|h| h.hour).or(self.hour).unwrap_or(0);
        let Some(i) = (1..self.devices.len()).find(|&i| self.devices[i].as_ref().is_none_or(|d| d.last < oldest)) else {
            return OTHER;
        };
        self.devices[i] = new;
        i as u16
    }

    /// What a connection carried. An inside address nobody is known to have
    /// counts for [`OTHER`]. A device is on the network it sends from.
    pub fn add(&mut self, inside: IpAddr, down: u64, up: u64) {
        let mut device = OTHER;
        if let Some((d, net)) = self.owners.get(&inside) {
            device = *d;
            if up > 0
                && let Some(d) = self.devices[usize::from(device)].as_mut()
                && d.network != *net
            {
                d.network.clone_from(net);
            }
        }
        let t = self.now.entry(device).or_default();
        t[0] = t[0].saturating_add(down);
        t[1] = t[1].saturating_add(up);
    }

    /// The time (seconds since 1970, once known): closes the hour when it is
    /// over and forgets hours older than `keep_days`.
    pub fn tick(&mut self, unix: Option<i64>, keep_days: u32) {
        let Some(h) = unix.and_then(|s| u32::try_from(s.div_euclid(3600)).ok()) else { return };
        match self.hour {
            Some(cur) if h == cur => {}
            Some(cur) if h > cur => self.close(cur),
            // The first time known, or the clock was ahead (an RTC before
            // NTP): hours still to come cannot be right, and what is there
            // of this one goes on.
            _ => {
                while self.hours.back().is_some_and(|x| x.hour > h) {
                    self.drop_hour(false);
                }
                if let Some(x) = self.hours.pop_back_if(|x| x.hour == h) {
                    self.rows -= x.rows.len();
                    for r in &x.rows {
                        let t = self.now.entry(r.device).or_default();
                        t[0] = t[0].saturating_add(u64::from(r.down) * 1024);
                        t[1] = t[1].saturating_add(u64::from(r.up) * 1024);
                    }
                }
            }
        }
        if self.hour != Some(h) {
            self.hour = Some(h);
            for d in self.devices.iter_mut().flatten() {
                d.last = d.last.min(h);
            }
        }
        let keep = keep_days.saturating_mul(24);
        while self.rows > MAX_ROWS || self.hours.front().is_some_and(|x| x.hour.saturating_add(keep) < h) {
            self.drop_hour(true);
        }
    }

    fn drop_hour(&mut self, oldest: bool) {
        let h = if oldest { self.hours.pop_front() } else { self.hours.pop_back() };
        self.rows -= h.map_or(0, |h| h.rows.len());
        self.changed = true;
    }

    fn close(&mut self, hour: u32) {
        let rows: Box<[Row]> = core::mem::take(&mut self.now)
            .into_iter()
            .map(|(device, [down, up])| Row { device, down: kib(down), up: kib(up) })
            .collect();
        for r in &rows {
            if let Some(d) = self.devices[usize::from(r.device)].as_mut() {
                d.last = hour;
            }
        }
        self.rows += rows.len();
        if !rows.is_empty() {
            self.hours.push_back(Hour { hour, rows });
            self.changed = true;
        }
    }

    /// Whether hours were finished or forgotten since the last call: time to
    /// [`Self::save`].
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    /// Forget all traffic counted (not who has which address).
    pub fn clear(&mut self) {
        self.now.clear();
        self.hours.clear();
        self.rows = 0;
        self.changed = false;
    }

    /// Rows of finished hours, and finished hours.
    pub fn size(&self) -> (usize, usize) {
        (self.rows, self.hours.len())
    }

    /// `None`: [`OTHER`].
    pub fn device_info(&self, d: u16) -> Option<&Device> {
        self.devices.get(usize::from(d))?.as_ref()
    }

    /// The traffic of a period up to now, summed per step. `tz_min`: the
    /// viewer's minutes east of UTC, where days begin.
    pub fn report(&self, range: Range, tz_min: i32) -> Report {
        let (size, steps) = range.steps();
        let (size, steps) = (i64::from(size) * 60, i64::from(steps));
        let tz = i64::from(tz_min.clamp(-1440, 1440));
        // Without a clock there is only the hour being counted.
        let hour = i64::from(self.hour.unwrap_or(0));
        let local = |h: i64| h * 60 + tz;
        // The last step: this hour, or the last of today.
        let last = match range {
            Range::Day => local(hour).div_euclid(size),
            Range::Week | Range::Month => (local(hour).div_euclid(1440) + 1) * (1440 / size) - 1,
        };
        let first = last - steps + 1;
        let step_of = |h: i64| Some(local(h).div_euclid(size) - first).filter(|s| (0..steps).contains(s));
        // One step at a time in a table of every device: the hours are in
        // order.
        let mut sums = alloc::vec![[0u64; 2]; self.devices.len()];
        let mut cells = Vec::new();
        let mut flush = |step: i64, sums: &mut [[u64; 2]]| {
            for (i, s) in sums.iter_mut().enumerate().filter(|(_, s)| **s != [0, 0]) {
                let [down, up] = core::mem::take(s);
                cells.push(Cell { step: step as u16, device: i as u16, down, up });
            }
        };
        let mut at = 0;
        for h in &self.hours {
            let Some(s) = step_of(i64::from(h.hour)) else { continue };
            if s != at {
                flush(at, &mut sums);
                at = s;
            }
            for r in &h.rows {
                let c = &mut sums[usize::from(r.device)];
                c[0] += u64::from(r.down) * 1024;
                c[1] += u64::from(r.up) * 1024;
            }
        }
        if let Some(s) = step_of(hour) {
            if s != at {
                flush(at, &mut sums);
                at = s;
            }
            for (&device, v) in &self.now {
                let c = &mut sums[usize::from(device)];
                c[0] += v[0];
                c[1] += v[1];
            }
        }
        flush(at, &mut sums);
        Report { start: self.hour.map(|_| (first * size - tz) * 60), cells }
    }
}

/// A name for the page: the host name, else what the key says.
pub fn label(d: Option<&Device>) -> String {
    let Some(d) = d else { return "Other devices".to_owned() };
    if !d.name.is_empty() {
        return d.name.clone();
    }
    alloc::format!("{}", d.key)
}
