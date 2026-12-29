//! What the reflector and the proxy have in common: which names are hosts,
//! rate limits, and tables no single device can fill.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::net::IpAddr;

use crate::wire::{Name, Record, TYPE_A, TYPE_AAAA, TYPE_NSEC};

/// Whether `name` can be a host: under `.local`, no label of a service
/// (`_ssh`). An SRV target that is not teaches nothing: learned, a service
/// name would open a service no rule allows; one outside `.local` would
/// lead the clients to a host elsewhere.
pub(crate) fn is_host_name(name: &Name) -> bool {
    let l = name.labels();
    l.len() >= 2 && name.ends_with_ignore_case(&[b"local"]) && !l.iter().any(|x| x.first() == Some(&b'_'))
}

/// The record types a learned host's name is good for.
pub(crate) fn is_host_type(rtype: u16) -> bool {
    matches!(rtype, TYPE_A | TYPE_AAAA | TYPE_NSEC)
}

/// An NSEC is about its own name (RFC 6762 §6.1).
pub(crate) fn is_own_nsec(r: &Record) -> bool {
    r.rtype == TYPE_NSEC && r.rdata.name.as_ref().is_some_and(|n| n.eq_ignore_case(&r.name))
}

/// A token bucket.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Bucket {
    /// In thousandths of a token.
    milli: u64,
    pub(crate) last_ms: u64,
}

impl Bucket {
    pub(crate) const fn full(burst: u64, now_ms: u64) -> Self {
        Bucket { milli: burst * 1000, last_ms: now_ms }
    }

    fn refill(&mut self, now_ms: u64, per_sec: u64, burst: u64) {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.milli = self.milli.saturating_add(elapsed.saturating_mul(per_sec)).min(burst * 1000);
        self.last_ms = now_ms;
    }

    pub(crate) fn ready(&mut self, now_ms: u64, per_sec: u64, burst: u64) -> bool {
        self.refill(now_ms, per_sec, burst);
        self.milli >= 1000
    }

    pub(crate) fn take(&mut self, now_ms: u64, per_sec: u64, burst: u64) -> bool {
        let ok = self.ready(now_ms, per_sec, burst);
        if ok {
            self.milli -= 1000;
        }
        ok
    }
}

/// Make room for one more item from `by` in a table of at most `max`, of
/// which one source holds at most `share`: over its share, its own item
/// expiring first goes; in a full table, that of the source holding most
/// (of several, the one whose item expires first).
/// `key`: an item's source and expiry.
pub(crate) fn make_room<T>(v: &mut Vec<T>, max: usize, share: usize, by: IpAddr, key: impl Fn(&T) -> (IpAddr, u64)) {
    let from = if v.iter().filter(|x| key(x).0 == by).count() >= share {
        by
    } else if v.len() >= max {
        // Per source: how many, and the soonest expiry.
        let mut held: BTreeMap<IpAddr, (usize, u64)> = BTreeMap::new();
        for x in v.iter() {
            let (by, expires) = key(x);
            let e = held.entry(by).or_insert((0, u64::MAX));
            *e = (e.0 + 1, e.1.min(expires));
        }
        let Some((&most, _)) = held.iter().max_by_key(|&(_, &(n, expires))| (n, Reverse(expires))) else { return };
        most
    } else {
        return;
    };
    if let Some(i) = (0..v.len()).filter(|&i| key(&v[i]).0 == from).min_by_key(|&i| key(&v[i]).1) {
        v.swap_remove(i);
    }
}
