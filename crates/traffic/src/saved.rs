//! The history as bytes, for the data partition (docs/traffic.md, "Saving"):
//!
//! ```text
//! u8  devices   each: u8 kind, key, str name, str network    only those with traffic
//! u32 hours     each: u32 hour, u32 rows, rows of
//!                 u8 device (0 = others, else 1 + index), u32 down, u32 up (KiB)
//! ```
//!
//! `str` = u8 length, UTF-8; numbers little endian. Hours ascend. The hour
//! being counted is saved as it is; [`Book::tick`] goes on with it when the
//! router is back within that hour.

use crate::{Book, Device, Hour, Key, MAX_DEVICES, MAX_ROWS, OTHER, Row, kib};
use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

/// The payload's version (in the record around it).
pub const VERSION: u32 = 1;
/// Room for [`Book::save`] on the disk.
pub const MAX_BYTES: usize = 2 * 1024 * 1024 - 512;
const ROW: usize = 9;
const HOUR: usize = 8;
/// The devices' table at most: a kind, and a key, a name and a network of a
/// length and 255 bytes each.
const DEVICES: usize = MAX_DEVICES * (1 + 3 * 256);
// All that `Book::tick` keeps fits: 31 days of hours, and the one being counted.
const _: () = assert!(DEVICES + 5 + (31 * 24 + 2) * HOUR + (MAX_ROWS + MAX_DEVICES) * ROW <= MAX_BYTES);

fn put_str(out: &mut Vec<u8>, s: &str) {
    let n = (0..=s.len().min(255)).rev().find(|&i| s.is_char_boundary(i)).unwrap_or(0);
    out.push(n as u8);
    out.extend_from_slice(&s.as_bytes()[..n]);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(a)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    fn str(&mut self) -> Option<&'a str> {
        let n = self.u8()?;
        core::str::from_utf8(self.take(n.into())?).ok()
    }
}

impl Book {
    /// All traffic counted, or `None`: there is nothing to save. Counts from
    /// before the time is known are not saved.
    pub fn save(&self) -> Option<Vec<u8>> {
        let current: Vec<Row> = self
            .now
            .iter()
            .map(|(&device, &[down, up])| Row { device, down: kib(down), up: kib(up) })
            .collect();
        let current = self.hour.filter(|_| !current.is_empty()).map(|h| (h, &current[..]));
        let hours: Vec<(u32, &[Row])> = self.hours.iter().map(|h| (h.hour, &h.rows[..])).chain(current).collect();
        if hours.is_empty() {
            return None;
        }
        // Slots → numbers in the file.
        let mut number = [0u8; MAX_DEVICES];
        let mut devices = Vec::new();
        for r in hours.iter().flat_map(|h| h.1) {
            let slot = usize::from(r.device);
            if number[slot] == 0
                && let Some(d) = self.device_info(r.device)
            {
                devices.push(d);
                number[slot] = devices.len() as u8; // 255 at most: slot 0 has no device
            }
        }
        let rows: usize = hours.iter().map(|h| h.1.len()).sum();
        let mut out = Vec::with_capacity(rows * ROW + hours.len() * HOUR + 64 * 1024);
        out.push(devices.len() as u8);
        for d in devices {
            match &d.key {
                Key::Mac(m) => {
                    out.push(1);
                    out.extend_from_slice(m);
                }
                Key::Peer(p) => {
                    out.push(2);
                    put_str(&mut out, p);
                }
                Key::Addr(IpAddr::V4(a)) => {
                    out.push(4);
                    out.extend_from_slice(&a.octets());
                }
                Key::Addr(IpAddr::V6(a)) => {
                    out.push(6);
                    out.extend_from_slice(&a.octets());
                }
            }
            put_str(&mut out, &d.name);
            put_str(&mut out, &d.network);
        }
        out.extend_from_slice(&(hours.len() as u32).to_le_bytes());
        for (hour, rows) in hours {
            out.extend_from_slice(&hour.to_le_bytes());
            out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
            for r in rows {
                out.push(number[usize::from(r.device)]);
                out.extend_from_slice(&r.down.to_le_bytes());
                out.extend_from_slice(&r.up.to_le_bytes());
            }
        }
        Some(out)
    }

    /// A book with the history [`Self::save`] wrote; `None`: not one.
    pub fn restore(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let mut b = Self::new();
        for _ in 0..r.u8()? {
            let key = match r.u8()? {
                1 => Key::Mac(r.array()?),
                2 => Key::Peer(r.str()?.to_owned()),
                4 => Key::Addr(IpAddr::from(r.array::<4>()?)),
                6 => Key::Addr(IpAddr::from(r.array::<16>()?)),
                _ => return None,
            };
            let (name, network): (String, String) = (r.str()?.to_owned(), r.str()?.to_owned());
            b.devices.push(Some(Device { key, name, network, last: 0 }));
        }
        let mut before = None;
        for _ in 0..r.u32()? {
            let (hour, n) = (r.u32()?, r.u32()? as usize);
            if before.is_some_and(|p| p >= hour) {
                return None;
            }
            before = Some(hour);
            let raw = r.take(n.checked_mul(ROW)?)?;
            let mut rows = Vec::with_capacity(n);
            for x in raw.as_chunks::<ROW>().0 {
                let u = |i: usize| u32::from_le_bytes([x[i], x[i + 1], x[i + 2], x[i + 3]]);
                let device = u16::from(x[0]);
                if device != OTHER {
                    b.devices.get_mut(usize::from(device))?.as_mut()?.last = hour;
                }
                rows.push(Row { device, down: u(1), up: u(5) });
            }
            b.rows += n;
            b.hours.push_back(Hour { hour, rows: rows.into_boxed_slice() });
        }
        r.0.is_empty().then_some(b)
    }
}
