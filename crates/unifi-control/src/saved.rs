//! The store's record of our devices' keys ([`Saved`]; area [`AREA`],
//! docs/unifi-devices.md §7). Secret.
//!
//! Format (version [`FORMAT`]): `u8 devices`, then per device `mac[6],
//! u8 flags (1 = confirmed, 2 = has an old key, 4 = foreign), key[16]` and, if
//! it has one, `old_key[16]`. A kernel from before flag 4 refuses a record
//! with it, so it changes nothing there.

use crate::{MAX_DEVICES, Saved};
use alloc::vec::Vec;
use unifi_proto::Key;

pub const AREA: &str = "unifi";
pub const FORMAT: u32 = 1;
/// Slot size of the area, in sectors: 32 KiB, [`MAX_DEVICES`] need 2.5.
pub const SLOT_SECTORS: u32 = 64;

pub fn encode<'a>(devices: impl IntoIterator<Item = &'a Saved>) -> Vec<u8> {
    let mut out = Vec::from([0]);
    for s in devices.into_iter().take(MAX_DEVICES) {
        out[0] += 1;
        out.extend(s.mac);
        out.push(u8::from(s.confirmed) | u8::from(s.old_key.is_some()) << 1 | u8::from(s.foreign) << 2);
        out.extend(s.key.bytes());
        out.extend(s.old_key.iter().flat_map(|k| *k.bytes()));
    }
    out
}

/// `None`: not such a record. Never a part of one: a device left out would
/// have to be reset by hand.
pub fn decode(version: u32, data: &[u8]) -> Option<Vec<Saved>> {
    if version != FORMAT {
        return None;
    }
    let (&count, mut rest) = data.split_first()?;
    if usize::from(count) > MAX_DEVICES {
        return None;
    }
    let mut out: Vec<Saved> = Vec::new();
    for _ in 0..count {
        let (mac, r) = rest.split_first_chunk::<6>()?;
        let (&flags, r) = r.split_first()?;
        let (key, mut r) = r.split_first_chunk::<16>()?;
        let mut old_key = None;
        if flags & 2 != 0 {
            let (k, after) = r.split_first_chunk::<16>()?;
            (old_key, r) = (Some(Key::new(*k)), after);
        }
        let s = Saved { mac: *mac, key: Key::new(*key), confirmed: flags & 1 != 0, old_key, foreign: flags & 4 != 0 };
        if flags > 7 || !s.valid() || out.iter().any(|o| o.mac == s.mac) {
            return None;
        }
        out.push(s);
        rest = r;
    }
    rest.is_empty().then_some(out)
}
