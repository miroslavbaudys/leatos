//! Announcements on UDP 10001: a device without a controller says every
//! 10 s who it is (broadcast and [`GROUP`]). `version, command, length`
//! (big endian), then fields of `type, length (2 bytes), value`.
//!
//! Anyone can send one: an entry for a list to look at, no more.

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::Mac;
use crate::lax::clean;

pub const PORT: u16 = 10001;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(233, 89, 188, 1);

/// Longest announcement read.
const MAX: usize = 1472;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub mac: Mac,
    pub ip: Option<Ipv4Addr>,
    /// The model code (`USC8`), empty if not given.
    pub model: String,
    pub version: String,
    pub hostname: String,
    pub uptime_secs: u32,
    /// In factory state, ready to be adopted.
    pub factory: bool,
}

/// Reads an announcement of a UniFi device (version 2, command 6).
/// Version 1 packets are answers to a scan, from other Ubiquiti programs
/// too, and `None`.
pub fn parse(b: &[u8]) -> Option<Announcement> {
    let [2, 6, l1, l2, fields @ ..] = b else { return None };
    let mut rest = fields;
    if b.len() > MAX || rest.len() != usize::from(u16::from_be_bytes([*l1, *l2])) {
        return None;
    }
    let mut mac = None;
    let mut a = Announcement {
        mac: [0; 6],
        ip: None,
        model: String::new(),
        version: String::new(),
        hostname: String::new(),
        uptime_secs: 0,
        factory: false,
    };
    while let [t, l1, l2, tail @ ..] = rest {
        let (v, next) = tail.split_at_checked(usize::from(u16::from_be_bytes([*l1, *l2])))?;
        rest = next;
        match (*t, v) {
            (0x01, _) => mac = Some(Mac::try_from(v).ok()?),
            // MAC and address of an interface; the first one counts.
            (0x02, [_, _, _, _, _, _, a1, a2, a3, a4]) if a.ip.is_none() => {
                a.ip = Some(Ipv4Addr::new(*a1, *a2, *a3, *a4));
            }
            (0x0a, [a1, a2, a3, a4]) => a.uptime_secs = u32::from_be_bytes([*a1, *a2, *a3, *a4]),
            (0x0b, _) => a.hostname = text(v),
            (0x15, _) => a.model = text(v),
            (0x16, _) => a.version = text(v),
            // One byte or four, 1 = factory state.
            (0x17, _) => a.factory = v.iter().any(|&b| b != 0),
            _ => {}
        }
    }
    // Bytes left over: a cut-off field.
    if !rest.is_empty() {
        return None;
    }
    a.mac = mac.filter(|m| m[0] & 1 == 0 && *m != [0; 6])?;
    Some(a)
}

fn text(v: &[u8]) -> String {
    clean(&String::from_utf8_lossy(v))
}
