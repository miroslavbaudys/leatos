//! Peer slots across a config change (docs/wireguard.md §6): a peer keeps
//! its slot (and with it its session keys and the local indices that carry
//! the slot) while its public key stays configured, so editing, adding or
//! removing one peer does not end the others' sessions.
//!
//! A freed slot is not handed out again for [`plan`]'s `hold`: packets
//! already queued for the tunnel carry their slot and are encrypted only as
//! they leave the queue, so a new peer in that slot at once could get a
//! removed peer's traffic sealed for it.

use alloc::vec;
use alloc::vec::Vec;

/// A config change's slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Per new peer (config order): its slot, `None` if every slot is taken.
    pub slot_of: Vec<Option<usize>>,
    /// Per new peer: it keeps the slot it had (same public key).
    pub kept: Vec<bool>,
    /// Slots whose peer is gone (the caller ends their sessions).
    pub freed: Vec<usize>,
}

/// `old[s]`: the public key in slot `s` (`None`: free); `free_since[s]`:
/// when slot `s` was last freed (0 = never used); `new`: the configured
/// public keys in order (a key listed twice gets a second slot); `now`,
/// `hold` in the caller's time unit. Kept keys keep their slots; new ones
/// take free slots whose hold has passed, longest free first, and only
/// when none has, the longest-free one still held. Slots freed by this
/// change are held from `now`.
pub fn plan(old: &[Option<[u8; 32]>], free_since: &[u64], new: &[[u8; 32]], now: u64, hold: u64) -> Plan {
    let n = old.len();
    let mut taken = vec![false; n];
    let mut slot_of = vec![None; new.len()];
    let mut kept = vec![false; new.len()];
    for (i, key) in new.iter().enumerate() {
        if let Some(s) = (0..n).find(|&s| !taken[s] && old[s].as_ref() == Some(key)) {
            taken[s] = true;
            slot_of[i] = Some(s);
            kept[i] = true;
        }
    }
    let freed: Vec<usize> = (0..n).filter(|&s| old[s].is_some() && !taken[s]).collect();
    // When each slot became free: this change's freed ones just now.
    let since = |s: usize| if freed.contains(&s) { now } else { free_since.get(s).copied().unwrap_or(0) };
    for slot in slot_of.iter_mut() {
        if slot.is_some() {
            continue;
        }
        let free = (0..n).filter(|&s| !taken[s] && (old[s].is_none() || freed.contains(&s)));
        let pick = free
            .clone()
            .filter(|&s| since(s).saturating_add(hold) <= now)
            .min_by_key(|&s| (since(s), s))
            .or_else(|| free.min_by_key(|&s| (since(s), s)));
        if let Some(s) = pick {
            taken[s] = true;
            *slot = Some(s);
        }
    }
    Plan { slot_of, kept, freed }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn from_nothing_slots_in_order() {
        let p = plan(&[None; 4], &[0; 4], &[k(1), k(2), k(3)], 100, 10);
        assert_eq!(p.slot_of, [Some(0), Some(1), Some(2)]);
        assert_eq!(p.kept, [false; 3]);
        assert!(p.freed.is_empty());
    }

    #[test]
    fn kept_keys_keep_their_slots_whatever_the_order() {
        let old = [Some(k(1)), Some(k(2)), Some(k(3)), None];
        // The first peer removed, the others reordered, one added.
        let p = plan(&old, &[0; 4], &[k(3), k(9), k(2)], 100, 10);
        assert_eq!(p.slot_of, [Some(2), Some(3), Some(1)]);
        assert_eq!(p.kept, [true, false, true]);
        assert_eq!(p.freed, [0]);
    }

    #[test]
    fn a_freed_slot_waits_out_its_hold() {
        let old = [Some(k(1)), Some(k(2)), None, None];
        // Slot 0 freed now: the new peer takes a free one that never held a peer.
        let p = plan(&old, &[0; 4], &[k(2), k(5)], 100, 10);
        assert_eq!(p.slot_of, [Some(1), Some(2)]);
        assert_eq!(p.freed, [0]);
        // Slot 2 freed at 95, slot 3 at 50: the longest free, past its hold.
        let old = [Some(k(1)), Some(k(2)), None, None];
        let p = plan(&old, &[0, 0, 95, 50], &[k(1), k(2), k(6)], 100, 10);
        assert_eq!(p.slot_of[2], Some(3));
        // Both still held: the longest free anyway (better than no slot).
        let p = plan(&old, &[0, 0, 95, 92], &[k(1), k(2), k(6)], 100, 10);
        assert_eq!(p.slot_of[2], Some(3));
    }

    #[test]
    fn full_and_replaced() {
        // Every slot taken: a replaced peer goes into the slot just freed
        // (the only one), a further one gets none.
        let old = [Some(k(1)), Some(k(2))];
        let p = plan(&old, &[0; 2], &[k(1), k(7), k(8)], 100, 10);
        assert_eq!(p.slot_of, [Some(0), Some(1), None]);
        assert_eq!(p.freed, [1]);
        assert_eq!(p.kept, [true, false, false]);
    }

    #[test]
    fn a_key_twice_gets_two_slots_and_nothing_else_moves() {
        let old = [Some(k(1)), None, None];
        let p = plan(&old, &[0; 3], &[k(1), k(1)], 100, 10);
        assert_eq!(p.slot_of, [Some(0), Some(1)]);
        assert_eq!(p.kept, [true, false]);
        // No change: every slot as it was, nothing freed.
        let old = [Some(k(1)), Some(k(2)), None];
        let p = plan(&old, &[0; 3], &[k(1), k(2)], 100, 10);
        assert_eq!(p.slot_of, [Some(0), Some(1)]);
        assert!(p.freed.is_empty());
    }
}
