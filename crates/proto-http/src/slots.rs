//! Which connection of the web interface to cut so that one of its slots
//! listens again (docs/security-audit.md §5 item 6).

/// A connection slot as [`evict`] sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// The client's source (`auth::source_key`).
    pub source: Option<u128>,
    /// Never cut: its credentials were checked, or it is an event stream.
    pub kept: bool,
    /// The request (head or body) is not all in, nothing is answered.
    pub arriving: bool,
    /// How long ago the client connected.
    pub age_ms: u64,
}

/// An answer gets this long before a source holding few slots loses it.
pub const ANSWER_MS: u64 = 1000;

/// Every slot is taken: which goes? One of the source holding the most; of
/// its connections a request that is still arriving before an answered one,
/// then the oldest. An answered one only when its source holds half of the
/// slots or the answer had [`ANSWER_MS`] (clients with several addresses
/// that take no answers). `None`: none may go yet.
pub fn evict(slots: &[Slot]) -> Option<usize> {
    let held = |src: Option<u128>| slots.iter().filter(|s| s.source == src).count();
    (0..slots.len())
        .filter(|&i| {
            let s = &slots[i];
            !s.kept && (s.arriving || held(s.source) * 2 >= slots.len() || s.age_ms >= ANSWER_MS)
        })
        .max_by_key(|&i| (held(slots[i].source), slots[i].arriving, slots[i].age_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn slot(source: u128, arriving: bool, age_ms: u64) -> Slot {
        Slot { source: Some(source), kept: false, arriving, age_ms }
    }

    #[test]
    fn one_source_with_every_slot() {
        let mut s: Vec<Slot> = (0..8).map(|i| slot(1, false, 80 - i)).collect();
        assert_eq!(evict(&s), Some(0), "the oldest, at once");
        s[5].arriving = true;
        assert_eq!(evict(&s), Some(5), "a request still arriving first");
        s[7].source = Some(2);
        s[7].arriving = true;
        assert_eq!(evict(&s), Some(5), "not the newcomer");
    }

    #[test]
    fn answers_nobody_takes_spread_over_sources() {
        let mut s: Vec<Slot> = [1, 1, 1, 2, 2, 2, 3, 3].iter().map(|&k| slot(k, false, 500)).collect();
        assert_eq!(evict(&s), None, "they get a second");
        s[1].age_ms = ANSWER_MS;
        assert_eq!(evict(&s), Some(1));
        s[7] = slot(9, true, 5000);
        s[1].age_ms = 1200;
        assert_eq!(evict(&s), Some(1), "the owner's request stays");
        // One address each.
        let s: Vec<Slot> = (0..8).map(|i| slot(i, false, 2000 + i as u64)).collect();
        assert_eq!(evict(&s), Some(7));
    }

    #[test]
    fn checked_credentials_stay() {
        let mut s: Vec<Slot> = (0..4).map(|_| slot(1, false, 9000)).collect();
        for x in &mut s {
            x.kept = true;
        }
        assert_eq!(evict(&s), None);
        s[2].kept = false;
        assert_eq!(evict(&s), Some(2));
        assert_eq!(evict(&[]), None);
    }
}
