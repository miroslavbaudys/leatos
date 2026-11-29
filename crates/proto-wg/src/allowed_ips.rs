//! Cryptokey routing (whitepaper §2): each peer's `allowed_ips`, longest
//! prefix match. Sending: which peer a packet to an address goes to.
//! Receiving: the inner source must map back to the peer it came from.
//!
//! A sorted list per family, longest prefix first: a home router has tens
//! of entries, so a linear scan of a few cache lines beats a trie.

use alloc::vec::Vec;
use core::net::IpAddr;

#[derive(Clone, Debug)]
pub struct AllowedIps<T> {
    v4: Vec<(u32, u8, T)>,
    v6: Vec<(u128, u8, T)>,
}

impl<T> Default for AllowedIps<T> {
    fn default() -> Self {
        Self { v4: Vec::new(), v6: Vec::new() }
    }
}

fn mask4(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

fn mask6(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << (128 - len as u32) }
}

impl<T: Clone + PartialEq> AllowedIps<T> {
    /// Add `addr/len` for `value` (host bits are cleared); an equal prefix
    /// is reassigned, as `wg set` does. `false` for a length past the
    /// family's.
    pub fn insert(&mut self, addr: IpAddr, len: u8, value: T) -> bool {
        match addr {
            IpAddr::V4(a) => {
                if len > 32 {
                    return false;
                }
                let net = u32::from(a) & mask4(len);
                insert_sorted(&mut self.v4, net, len, value);
            }
            IpAddr::V6(a) => {
                if len > 128 {
                    return false;
                }
                let net = u128::from(a) & mask6(len);
                insert_sorted(&mut self.v6, net, len, value);
            }
        }
        true
    }

    /// Remove every prefix of `value`.
    pub fn remove(&mut self, value: &T) {
        self.v4.retain(|e| e.2 != *value);
        self.v6.retain(|e| e.2 != *value);
    }

    /// The value of the longest prefix holding `addr`.
    pub fn lookup(&self, addr: IpAddr) -> Option<&T> {
        match addr {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                self.v4.iter().find(|(n, l, _)| a & mask4(*l) == *n).map(|e| &e.2)
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                self.v6.iter().find(|(n, l, _)| a & mask6(*l) == *n).map(|e| &e.2)
            }
        }
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn insert_sorted<A: PartialEq + Copy, T>(v: &mut Vec<(A, u8, T)>, net: A, len: u8, value: T) {
    if let Some(e) = v.iter_mut().find(|e| e.0 == net && e.1 == len) {
        e.2 = value;
        return;
    }
    let at = v.iter().position(|e| e.1 < len).unwrap_or(v.len());
    v.insert(at, (net, len, value));
}
