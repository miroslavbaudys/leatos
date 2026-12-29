//! The store's record of the clients kept away from an access point
//! ([`crate::Control::blocked`]; area [`AREA`], docs/unifi-devices.md §27):
//! an access point does not forget them by itself, a router that restarts
//! would. Its own area: a kernel that does not know it leaves it alone, and
//! still reads the keys.
//!
//! Format (version [`FORMAT`]): `u16 count` (little endian), then per client
//! `access point[6], client[6]`.

use crate::{MAX_DEVICES, MAX_KICKS};
use alloc::vec::Vec;
use unifi_proto::Mac;

pub const AREA: &str = "blocked";
pub const FORMAT: u32 = 1;
/// Slot size of the area, in sectors: 16 KiB, all of them need 12.
pub const SLOT_SECTORS: u32 = 32;
/// Most clients: all that can be kept away at once.
pub const MAX: usize = MAX_DEVICES * MAX_KICKS;

pub fn encode(list: &[(Mac, Mac)]) -> Vec<u8> {
    let list = &list[..list.len().min(MAX)];
    let mut out = Vec::from((list.len() as u16).to_le_bytes());
    for (ap, client) in list {
        out.extend(ap);
        out.extend(client);
    }
    out
}

/// `None`: not such a record.
pub fn decode(version: u32, data: &[u8]) -> Option<Vec<(Mac, Mac)>> {
    let (count, rest) = data.split_first_chunk::<2>().filter(|_| version == FORMAT)?;
    let (list, []) = rest.as_chunks::<12>() else { return None };
    if list.len() != usize::from(u16::from_le_bytes(*count)) || list.len() > MAX {
        return None;
    }
    let mac = |b: &[u8]| -> Mac { core::array::from_fn(|i| b[i]) };
    Some(list.iter().map(|b| (mac(&b[..6]), mac(&b[6..]))).collect())
}
