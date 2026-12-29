//! The ISP's routers from their Router Advertisements (RFC 4861 §6.3.4,
//! sans-IO), and when to solicit them (RFC 7559).
//!
//! [`Heard`] collects the RAs of one round of received frames,
//! [`Discovery`] takes them, names the default router
//! ([`Discovery::router`]) and says when a solicitation is due
//! ([`Discovery::poll`]).

use super::ra::{self, RouterInfo};
use alloc::vec::Vec;
use core::net::Ipv6Addr;

/// Routers of one round that are kept; more are ignored.
const MAX_HEARD: usize = 8;
/// Default routers remembered; more are ignored.
const MAX_ROUTERS: usize = 4;
/// The first solicitation is repeated after this long, then ever more
/// rarely up to `RS_MAX_MS` (RFC 7559 §2). Two are never closer.
const RS_INTERVAL_MS: u64 = 4_000;
const RS_MAX_MS: u64 = 3_600_000;
/// An MTU option outside this is ignored (IPv6's minimum, Ethernet's).
const MTUS: core::ops::RangeInclusive<u32> = 1280..=1500;

/// RAs received since the last [`Heard::take`]: the newest of each router.
#[derive(Debug, Default)]
pub struct Heard(Vec<RouterInfo>);

impl Heard {
    /// A received frame; anything but a valid RA is ignored.
    pub fn push(&mut self, frame: &[u8]) {
        let Some(r) = ra::parse_frame(frame) else { return };
        match self.0.iter().position(|h| h.router == r.router) {
            Some(i) => self.0[i] = r,
            None if self.0.len() < MAX_HEARD => self.0.push(r),
            None => {}
        }
    }

    pub fn take(&mut self) -> Vec<RouterInfo> {
        core::mem::take(&mut self.0)
    }
}

struct Router {
    addr: Ipv6Addr,
    /// Its router lifetime's end (ms).
    until: u64,
    mtu: Option<u16>,
    /// Heard since the link last came up.
    fresh: bool,
}

pub struct Discovery {
    routers: Vec<Router>,
    /// The default router: one of `routers`. It stays while its lifetime
    /// lasts, whoever else advertises.
    current: Option<Ipv6Addr>,
    soliciting: bool,
    next_rs: u64,
    /// The interval after the next solicitation, and when the last went out.
    rt: u64,
    last_rs: Option<u64>,
    rng: u64,
}

impl Discovery {
    pub fn new(now: u64, seed: u64) -> Self {
        Discovery {
            routers: Vec::new(),
            current: None,
            soliciting: true,
            next_rs: now,
            rt: RS_INTERVAL_MS,
            last_rs: None,
            rng: seed | 1,
        }
    }

    /// A router's RA. Lifetime 0: it is no default router (any more).
    pub fn heard(&mut self, now: u64, r: &RouterInfo) {
        let mtu = r.mtu.filter(|m| MTUS.contains(m)).map(|m| m as u16);
        let known = self.routers.iter().position(|k| k.addr == r.router);
        if r.lifetime_secs == 0 {
            if let Some(i) = known {
                self.routers.remove(i);
            }
        } else {
            let until = now + u64::from(r.lifetime_secs) * 1000;
            match known {
                Some(i) => {
                    let k = &mut self.routers[i];
                    (k.until, k.fresh, k.mtu) = (until, true, mtu.or(k.mtu));
                }
                None if self.routers.len() < MAX_ROUTERS => self.routers.push(Router { addr: r.router, until, mtu, fresh: true }),
                None => return,
            }
            self.soliciting = false;
        }
        self.select(now);
    }

    /// The link came back: maybe another network. Ask again; the router
    /// known stays until another one answers.
    pub fn link_up(&mut self, now: u64) {
        for r in &mut self.routers {
            r.fresh = false;
        }
        self.solicit(now);
    }

    /// Timers. True: send a Router Solicitation now.
    pub fn poll(&mut self, now: u64) -> bool {
        self.routers.retain(|r| r.until > now);
        self.select(now);
        if !self.soliciting || now < self.next_rs {
            return false;
        }
        self.last_rs = Some(now);
        self.next_rs = now + self.rt - self.rt / 10 + self.random(self.rt / 5);
        self.rt = (self.rt * 2).min(RS_MAX_MS);
        true
    }

    /// The default router (link-local).
    pub fn router(&self) -> Option<Ipv6Addr> {
        self.current
    }

    /// The link's MTU, if the default router named one.
    pub fn mtu(&self) -> Option<u16> {
        self.routers.iter().find(|r| Some(r.addr) == self.current)?.mtu
    }

    /// When [`Self::poll`] has something to do.
    pub fn next_deadline(&self) -> u64 {
        let rs = if self.soliciting { self.next_rs } else { u64::MAX };
        self.routers.iter().map(|r| r.until).min().unwrap_or(u64::MAX).min(rs)
    }

    fn select(&mut self, now: u64) {
        let had = self.current;
        let cur = self.routers.iter().find(|r| Some(r.addr) == had);
        if !cur.is_some_and(|r| r.fresh) {
            // Gone, or silent since the link came back: one that was heard.
            let next = self.routers.iter().find(|r| r.fresh).or(cur).or(self.routers.first());
            self.current = next.map(|r| r.addr);
        }
        if had.is_some() && self.current.is_none() {
            self.solicit(now);
        }
    }

    fn solicit(&mut self, now: u64) {
        self.soliciting = true;
        self.rt = RS_INTERVAL_MS;
        self.next_rs = self.last_rs.map_or(now, |t| now.max(t + RS_INTERVAL_MS));
    }

    fn random(&mut self, below: u64) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d) % (below + 1)
    }
}

#[cfg(test)]
mod tests;
