//! Rate shaper: wraps any qdisc and releases packets no faster than a
//! configured rate, so the router becomes the bottleneck and the queue (and
//! the AQM managing it) lives here instead of in a dumb upstream buffer
//! (docs/bufferbloat-cake.md §1, §6b).
//!
//! Like CAKE's shaper it is rate-based, not a token bucket: each released
//! packet advances `next_tx` by its transmission time at the shaped rate
//! (wire length plus per-packet `overhead`). Two details keep it accurate
//! and cheap:
//! - **Release window** (`burst_ns`): a packet may leave up to `burst_ns`
//!   before `next_tx`, so the datapath wakes about once per window instead of
//!   once per packet (at 42 Mbit/s a 1514 B frame takes 288 µs). The
//!   long-run rate is unaffected because `next_tx` still accumulates.
//! - **No credit after idle**: if `next_tx` fell more than `burst_ns` behind
//!   `now` (the link was idle or the wake-up was late), it restarts from
//!   `now`, so an idle period never turns into a line-rate burst.
//!
//! The inner qdisc sees the shaper's waiting time as sojourn, so CoDel
//! reacts to queues the shaper creates.
//!
//! **Ingress mode** ([`Shaper::ingress`], CAKE's `ingress` keyword): the
//! shaper sits *behind* the link it shapes (the download, between WAN RX
//! and forwarding), so every packet that arrived has already used that
//! link. Packets the inner qdisc drops (AQM at dequeue, overflow at
//! enqueue) are therefore still charged to the rate, and so is traffic
//! that bypasses the queue ([`Shaper::charge`]: frames for the router
//! itself, firewall drops). Without this, a flood of dropped packets would
//! let the rest through faster than the link and the queue would move back
//! upstream.
//!
//! **Failsafe** (CAKE's `failsafe_next_packet`): a second release time,
//! `failsafe_tx`, advances by 1.5x the transmission time of each *released*
//! packet and never for charges. A packet may leave when either time
//! allows, so what is kept always gets at least 2/3 of the rate. The
//! release window applies to `next_tx` only: restarted at `now` after each
//! normal release, a failsafe with the window would come before the main
//! clock in any backlog (1 ms window, 122 µs packets) and let packets out
//! early that the main clock then paid for (half of all releases at the
//! rate counted as failsafe ones, the apu4's soak). Without it,
//! traffic that ignores drops and arrives a little faster than the shaped
//! rate (the line is faster than the shaping) is all charged, `next_tx`
//! runs ahead of `now` without bound, and delivery collapses (a host
//! simulation: 16 % of the rate at 1.05x, nothing at 1.2x; the apu4 saw a
//! 417 ms wait behind a 97 ms queue).
//!
//! **Charges are capped** at [`MAX_CHARGE_LEAD_NS`] ahead of `now`. A
//! line that delivers no faster than the shaped rate stays within a few
//! milliseconds of it; a larger lead only counts traffic beyond the rate,
//! which the shaper cannot hold back, and it would keep the link at the
//! failsafe's 2/3 for seconds after an overload ends (CAKE has no cap).

use crate::{Dequeue, Packet, Qdisc, Stats};

/// Ingress: how far charges may push the next release ahead of `now`
/// (module docs).
pub const MAX_CHARGE_LEAD_NS: u64 = 50_000_000;

#[derive(Clone, Copy, Debug)]
pub struct Rate {
    /// Shaped rate in bits per second.
    pub bits_per_sec: u64,
    /// Bytes added to every packet's length for shaping (link-layer framing
    /// the router doesn't see: Ethernet preamble+IFG+FCS, PPPoE, VLAN, ...).
    pub overhead: u32,
    /// Release window, see the module docs.
    pub burst_ns: u64,
}

impl Rate {
    pub fn kbit(kbit_per_sec: u64) -> Self {
        Self {
            bits_per_sec: kbit_per_sec * 1000,
            overhead: 0,
            burst_ns: 1_000_000,
        }
    }

    /// Nanoseconds to send `len` bytes (+ overhead) at this rate.
    pub fn tx_time_ns(&self, len: usize) -> u64 {
        let bits = (len as u64 + self.overhead as u64) * 8;
        (bits as u128 * 1_000_000_000).div_ceil(self.bits_per_sec.max(1) as u128) as u64
    }

    /// Byte limit for a queue drained at this rate, so that a full queue
    /// waits about `budget_ns`: the full-size packets (with `overhead`)
    /// the rate sends in that time, clamped to `min..=max` (`max` wins if
    /// they cross). A fixed byte limit is a different delay at every rate
    /// (384 × 1514 B: 52 ms at 90 Mbit/s, 260 ms at 18 Mbit/s): TCP slow
    /// start fills the queue faster than CoDel's first drop (one interval)
    /// can stop it, so the limit is what bounds that spike.
    pub fn queue_limit_bytes(&self, budget_ns: u64, min: usize, max: usize) -> usize {
        let per_packet = self.tx_time_ns(crate::codel::MAX_PACKET).max(1);
        let packets = (budget_ns / per_packet) as usize;
        packets
            .saturating_mul(crate::codel::MAX_PACKET)
            .max(min)
            .min(max)
    }
}

pub struct Shaper<Q> {
    inner: Q,
    rate: Option<Rate>,
    next_tx: u64,
    /// Ingress: release time that charges don't move (module docs).
    failsafe_tx: u64,
    /// Ingress: the failsafe and the charge cap are on (default; off only
    /// for the lab's negative control, [`Shaper::set_failsafe`]).
    failsafe: bool,
    /// Charge drops and bypassing traffic to the rate (module docs).
    ingress: bool,
    /// Times the shaper held back a waiting packet (diagnostics).
    pub throttled: u64,
    /// Ingress mode: bytes charged without being released (drops and
    /// traffic that bypassed the queue; diagnostics).
    pub charged_bytes: u64,
    /// Ingress: packets released only because of the failsafe.
    pub failsafe_releases: u64,
    /// Longest time a waiting packet was held back since the last
    /// [`Shaper::take_max_held_ns`] (diagnostics: a large value means
    /// charges ran ahead of `now`).
    max_held_ns: u64,
}

impl<Q> Shaper<Q> {
    /// `rate: None` = pass-through (no shaping).
    pub fn new(inner: Q, rate: Option<Rate>) -> Self {
        Self {
            inner,
            rate,
            next_tx: 0,
            failsafe_tx: 0,
            failsafe: true,
            ingress: false,
            throttled: 0,
            charged_bytes: 0,
            failsafe_releases: 0,
            max_held_ns: 0,
        }
    }

    /// A shaper behind the link it shapes (module docs: ingress mode).
    pub fn ingress(inner: Q, rate: Option<Rate>) -> Self {
        Self {
            ingress: true,
            ..Self::new(inner, rate)
        }
    }

    /// Turn the failsafe and the charge cap off (the shaper before
    /// 2026-12-05, whose delivery collapses under an overload): only for
    /// the lab's negative control (boot argument `ingress_failsafe=0`).
    pub fn set_failsafe(&mut self, on: bool) {
        self.failsafe = on;
    }

    pub fn is_ingress(&self) -> bool {
        self.ingress
    }

    /// Ingress mode: `packets` packets of `bytes` bytes in total crossed the
    /// shaped link but never entered the queue (or left it as drops). They
    /// push the next release back by their transmission time. A no-op
    /// without a rate or outside ingress mode.
    pub fn charge(&mut self, bytes: usize, packets: usize, now: u64) {
        if !self.ingress || packets == 0 {
            return;
        }
        let Some(rate) = self.rate else {
            return;
        };
        self.charged_bytes += bytes as u64;
        let bits = (bytes as u64 + packets as u64 * rate.overhead as u64) * 8;
        let t = (bits as u128 * 1_000_000_000).div_ceil(rate.bits_per_sec.max(1) as u128) as u64;
        // Later, never earlier: the cap limits what charges add.
        let lead = if self.failsafe { MAX_CHARGE_LEAD_NS } else { u64::MAX / 4 };
        let charged = (self.release_base(rate, now) + t).min(now.saturating_add(lead));
        self.next_tx = self.next_tx.max(charged);
    }

    /// Where the next transmission time starts from: `next_tx`, unless the
    /// link was idle beyond the window (no credit for idle time).
    fn release_base(&self, rate: Rate, now: u64) -> u64 {
        Self::base(self.next_tx, rate, now)
    }

    fn base(t: u64, rate: Rate, now: u64) -> u64 {
        if t + rate.burst_ns < now { now } else { t }
    }

    /// When the next packet may leave, as compared with `now` plus the
    /// release window: `next_tx`, or in ingress mode the earlier of it and
    /// `failsafe_tx` without a window (the failsafe is due at its time, so
    /// it never comes first while the main clock keeps up: module docs).
    fn release_at(&self, rate: Rate) -> u64 {
        if self.ingress && self.failsafe {
            self.next_tx.min(self.failsafe_tx.saturating_add(rate.burst_ns))
        } else {
            self.next_tx
        }
    }

    /// Longest hold-back of a waiting packet since the previous call
    /// (resets it).
    pub fn take_max_held_ns(&mut self) -> u64 {
        core::mem::take(&mut self.max_held_ns)
    }

    pub fn inner(&self) -> &Q {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut Q {
        &mut self.inner
    }

    pub fn rate(&self) -> Option<Rate> {
        self.rate
    }

    pub fn set_rate(&mut self, rate: Option<Rate>) {
        self.rate = rate;
    }
}

impl<Q> Shaper<Q> {
    /// Charge what the queue dropped since its stats were `before`, given
    /// the bytes that came in and went out on purpose.
    fn charge_drops<P: Packet>(&mut self, before: Stats, came: usize, released: usize, now: u64)
    where
        Q: Qdisc<P>,
    {
        let after = self.inner.stats();
        let drops = after.dropped.saturating_sub(before.dropped) as usize;
        let gone = (before.backlog_bytes + came).saturating_sub(after.backlog_bytes + released);
        self.charge(gone, drops, now);
    }
}

impl<P: Packet, Q: Qdisc<P>> Qdisc<P> for Shaper<Q> {
    fn enqueue(&mut self, p: P, now_ns: u64) -> Result<(), P> {
        // Ingress: every packet dropped to make room (or this one) used the
        // link; `Err` returns only one of them.
        let before = self.ingress.then(|| (self.inner.stats(), p.len_bytes()));
        let r = self.inner.enqueue(p, now_ns);
        if let Some((b, n)) = before {
            self.charge_drops(b, n, 0, now_ns);
        }
        r
    }

    fn dequeue(&mut self, now: u64) -> Dequeue<P> {
        let Some(rate) = self.rate else {
            return self.inner.dequeue(now);
        };
        let release = self.release_at(rate);
        if release > now + rate.burst_ns {
            if self.inner.stats().backlog_packets == 0 {
                return Dequeue::Empty;
            }
            self.throttled += 1;
            self.max_held_ns = self.max_held_ns.max(release - now);
            return Dequeue::WaitUntil(release - rate.burst_ns);
        }
        // Ingress: what the AQM drops while dequeuing is charged too.
        let before = self.ingress.then(|| self.inner.stats());
        let d = self.inner.dequeue(now);
        if let Some(b) = before {
            let released = match &d {
                Dequeue::Packet(p) => p.len_bytes(),
                _ => 0,
            };
            self.charge_drops(b, 0, released, now);
        }
        match d {
            Dequeue::Packet(p) => {
                // No credit for idle time or late wake-ups beyond the window.
                let t = rate.tx_time_ns(p.len_bytes());
                // The failsafe counts on from its own time only for a
                // packet it let out; else it starts at `now`, so a long
                // backlog at the full rate can't push it ahead (it gains
                // 0.5x per packet; CAKE's would) and blunt it later.
                let via_failsafe = self.failsafe && self.next_tx > now + rate.burst_ns;
                self.failsafe_releases += via_failsafe as u64;
                let fbase = if via_failsafe { Self::base(self.failsafe_tx, rate, now) } else { now };
                self.failsafe_tx = fbase + t + t / 2;
                self.next_tx = self.release_base(rate, now) + t;
                Dequeue::Packet(p)
            }
            other => other,
        }
    }

    fn has_room(&self) -> bool {
        self.inner.has_room()
    }

    fn stats(&self) -> Stats {
        self.inner.stats()
    }
}

#[cfg(test)]
mod tests;
