//! A handshake rate limit per source address (whitepaper §5.3, as Linux's
//! `ratelimiter.c`): under load, after the cookie proved the address, each
//! source gets [`PER_SECOND`] handshake messages with bursts of [`BURST`].
//! Without it one address that knows our public key keeps the CPU busy with
//! X25519 and every other peer waiting. Bounded: [`SOURCES`] addresses, a
//! new one takes the place of the one unheard for longest.

use core::net::Ipv4Addr;

use crate::SEC;

pub const PER_SECOND: u64 = 20;
pub const BURST: u64 = 5;
pub const SOURCES: usize = 64;

/// What one message costs, in ns of waiting.
const COST: u64 = SEC / PER_SECOND;

#[derive(Clone, Copy)]
struct Source {
    addr: Ipv4Addr,
    /// Credit in ns, at most `BURST * COST`, as of `at`.
    credit: u64,
    at: u64,
}

#[derive(Default)]
pub struct Limiter {
    sources: alloc::vec::Vec<Source>,
}

impl Limiter {
    /// A message from `addr`: may it be worked on?
    pub fn allow(&mut self, addr: Ipv4Addr, now: u64) -> bool {
        if let Some(s) = self.sources.iter_mut().find(|s| s.addr == addr) {
            s.credit = s.credit.saturating_add(now.saturating_sub(s.at)).min(BURST * COST);
            s.at = now;
            let ok = s.credit >= COST;
            if ok {
                s.credit -= COST;
            }
            return ok;
        }
        let new = Source { addr, credit: (BURST - 1) * COST, at: now };
        if self.sources.len() < SOURCES {
            self.sources.push(new);
        } else if let Some(s) = self.sources.iter_mut().min_by_key(|s| s.at) {
            *s = new;
        }
        true
    }

    /// Addresses remembered.
    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}
