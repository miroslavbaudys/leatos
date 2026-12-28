//! Which upstream server to ask (docs/dns-upstreams.md): one preferred
//! server, kept until it stops answering or another is clearly faster.
//!
//! - **Health**: a server is *down* after [`MISSES`] queries in a row
//!   without an answer, each sent at least [`MISS_MS`] ago, after
//!   [`REFUSALS`] REFUSED in a row, or at once when its connection failed
//!   ([`Servers::failed`]). It is skipped for [`HOLD_MIN_MS`], doubling to
//!   [`HOLD_MAX_MS`] while it keeps failing (then one miss is enough); an
//!   answer ends that.
//! - **Speed** ([`Order::Adaptive`]): now and then a few queries also go to
//!   one other server (a [`Round`]). Both are timed on the same question at
//!   the same moment, with their connections already open. Once
//!   [`PAIRS_MIN`] pairs say so (medians: [`FASTER_MS`] and 20 % faster)
//!   that server is preferred. These copies never change an answer by
//!   themselves; the resolver uses one only if the preferred server is late
//!   or failed.

use alloc::vec::Vec;
use core::net::IpAddr;

/// Unanswered queries in a row that make a server down.
const MISSES: u32 = 3;
/// … if each of them is at least this old (younger ones may yet be answered).
const MISS_MS: u64 = 1_000;
/// REFUSED answers in a row that make a server down.
const REFUSALS: u32 = 3;
pub const HOLD_MIN_MS: u64 = 2_000;
pub const HOLD_MAX_MS: u64 = 60_000;

/// Time between measuring rounds, until every server has been compared …
const ROUND_FIRST_MS: u64 = 60_000;
/// … and from then on.
const ROUND_MS: u64 = 600_000;
/// Pairs a round wants, the copies it may send for them, its length.
const ROUND_PAIRS: usize = 4;
const ROUND_COPIES: usize = 8;
const ROUND_LEN_MS: u64 = 25_000;
/// A side of a pair that takes longer counts as this (no answer too).
const PAIR_MAX_MS: u32 = 1_000;
/// Pairs kept per server, and needed to compare.
const PAIRS: usize = 16;
const PAIRS_MIN: usize = 8;
/// How much faster another server must be (and 20 %).
const FASTER_MS: u32 = 5;

/// A second server is asked when the first has not answered for this long,
/// or for three times its usual response time.
const HEDGE_MIN_MS: u64 = 150;
const HEDGE_MAX_MS: u64 = 750;

/// Response times kept per server.
const RTTS: usize = 9;

/// How the upstream list is used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Order {
    /// Keep one server; ask a second one early when it is slow, change when
    /// it fails or another is clearly faster.
    #[default]
    Adaptive,
    /// The first server of the list that is up, always; the next one only
    /// when it fails or times out (a first server that knows private
    /// names).
    Strict,
    /// No memory of failures at all: always the first, the next one per
    /// query on a timeout (a negative control).
    Fixed,
}

#[derive(Clone, Debug)]
struct Server {
    ip: IpAddr,
    /// The last [`RTTS`] response times, in ms: their median is the usual
    /// one (a moving average kept a boot's first answer, seconds late, for
    /// dozens of queries).
    rtts: Vec<u32>,
    /// Queries since the last answer, and when the first [`MISSES`] of them
    /// went out.
    misses: u32,
    miss_at: [u64; MISSES as usize],
    refusals: u32,
    /// Down until then (0: up); the last hold (0: none since an answer).
    down_until: u64,
    hold_ms: u64,
    /// (preferred, this one) in ms, newest last.
    pairs: Vec<(u32, u32)>,
    measured_ms: u64,
    asked: u64,
    answered: u64,
    failures: u64,
}

impl Server {
    fn new(ip: IpAddr) -> Self {
        Server {
            ip,
            rtts: Vec::new(),
            misses: 0,
            miss_at: [0; MISSES as usize],
            refusals: 0,
            down_until: 0,
            hold_ms: 0,
            pairs: Vec::new(),
            measured_ms: 0,
            asked: 0,
            answered: 0,
            failures: 0,
        }
    }

    fn rtt_ms(&self) -> Option<u32> {
        (!self.rtts.is_empty()).then(|| median(self.rtts.clone()))
    }

    fn is_down(&self, now: u64) -> bool {
        now < self.down_until
    }

    fn mark_down(&mut self, now: u64) {
        self.misses = 0;
        self.refusals = 0;
        if self.is_down(now) {
            return;
        }
        self.hold_ms = (self.hold_ms * 2).clamp(HOLD_MIN_MS, HOLD_MAX_MS);
        self.down_until = now + self.hold_ms;
        self.failures += 1;
        self.rtts.clear();
    }
}

/// One question timed at two servers.
#[derive(Debug)]
struct Pair {
    id: u16,
    sent_ms: u64,
    preferred: Option<u32>,
    other: Option<u32>,
}

/// A few queries copied to `target`.
#[derive(Debug)]
struct Round {
    target: IpAddr,
    started_ms: u64,
    copies: usize,
    done: usize,
    /// The target's connection is being opened: no copies until it answers.
    warming: bool,
    open: Vec<Pair>,
}

/// One server for the status page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerStatus {
    pub ip: IpAddr,
    /// Asked first now.
    pub preferred: bool,
    /// Skipped for this long yet.
    pub down_ms: Option<u64>,
    /// Usual response time.
    pub rtt_ms: Option<u32>,
    pub asked: u64,
    pub answered: u64,
    /// Times it went down.
    pub failures: u64,
}

#[derive(Debug, Default)]
pub struct Servers {
    order: Order,
    ips: Vec<IpAddr>,
    list: Vec<Server>,
    preferred: usize,
    /// The last preferred server that answered ([`Self::reset`]).
    proven: usize,
    round: Option<Round>,
    /// `None`: [`ROUND_FIRST_MS`] after the next query.
    next_round: Option<u64>,
    /// No measuring rounds (the first answer of a failover still counts).
    still: bool,
    /// Times another server became the preferred one.
    pub switches: u64,
}

fn median(mut v: Vec<u32>) -> u32 {
    v.sort_unstable();
    v[v.len() / 2]
}

impl Servers {
    pub fn set_order(&mut self, order: Order) {
        if self.order != order {
            self.order = order;
            self.prefer_first();
        }
    }

    /// Compare the servers' speed (the default), or not.
    pub fn set_measure(&mut self, on: bool) {
        self.still = !on;
        if !on {
            self.round = None;
        }
    }

    /// A new list, in order of preference (doubles left out). Servers that
    /// stay keep what is known about them; the first is preferred again.
    pub fn set(&mut self, servers: Vec<IpAddr>) {
        let mut ips: Vec<IpAddr> = Vec::with_capacity(servers.len());
        for ip in servers {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        if ips == self.ips {
            return;
        }
        let mut old = core::mem::take(&mut self.list);
        self.list = ips
            .iter()
            .map(|&ip| match old.iter().position(|s| s.ip == ip) {
                Some(i) => old.swap_remove(i),
                None => Server::new(ip),
            })
            .collect();
        self.ips = ips;
        self.prefer_first();
    }

    fn prefer_first(&mut self) {
        self.preferred = 0;
        self.proven = 0;
        self.forget_pairs();
    }

    /// Pairs are measured against the preferred server: a new one starts
    /// them over.
    fn forget_pairs(&mut self) {
        self.round = None;
        self.next_round = None;
        for s in &mut self.list {
            s.pairs.clear();
        }
    }

    /// The WAN came or went: failures said nothing about the servers, nor
    /// do switches to one that has not answered since.
    pub fn reset(&mut self) {
        self.round = None;
        if self.preferred != self.proven {
            self.preferred = self.proven;
            self.forget_pairs();
        }
        for s in &mut self.list {
            s.down_until = 0;
            s.hold_ms = 0;
            s.misses = 0;
            s.refusals = 0;
        }
    }

    pub fn ips(&self) -> &[IpAddr] {
        &self.ips
    }

    pub fn len(&self) -> usize {
        self.ips.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
    }

    fn get(&mut self, ip: IpAddr) -> Option<&mut Server> {
        self.list.iter_mut().find(|s| s.ip == ip)
    }

    /// Servers that stopped answering go down; the preferred one gives its
    /// place to the next that is up.
    fn refresh(&mut self, now: u64) {
        if self.order == Order::Fixed {
            return;
        }
        for s in &mut self.list {
            let limit = if s.hold_ms > 0 { 1 } else { MISSES };
            if s.misses >= limit && now >= s.miss_at[limit as usize - 1] + MISS_MS {
                s.mark_down(now);
            }
        }
        let n = self.list.len();
        if self.order == Order::Adaptive
            && self.list.get(self.preferred).is_some_and(|s| s.is_down(now))
            && let Some(i) = (1..n).map(|k| (self.preferred + k) % n).find(|&i| !self.list[i].is_down(now))
        {
            self.prefer(i);
        }
    }

    fn prefer(&mut self, i: usize) {
        self.preferred = i;
        self.switches += 1;
        self.forget_pairs();
    }

    /// The next server to ask, none of `asked`: the preferred one, then the
    /// list's order from it; those that are down last (the soonest to be
    /// tried again first), or not at all with `up_only`.
    pub fn next(&mut self, now: u64, asked: &[IpAddr], up_only: bool) -> Option<IpAddr> {
        self.refresh(now);
        let n = self.list.len();
        let start = if self.order == Order::Adaptive { self.preferred } else { 0 };
        let fixed = self.order == Order::Fixed;
        let fresh = || (0..n).map(|k| &self.list[(start + k) % n]).filter(|s| !asked.contains(&s.ip));
        let up = fresh().find(|s| fixed || !s.is_down(now));
        if up_only {
            return up.map(|s| s.ip);
        }
        up.or_else(|| fresh().min_by_key(|s| s.down_until)).map(|s| s.ip)
    }

    /// How long `ip` may take before a second server is asked too.
    pub fn hedge_ms(&self, ip: IpAddr) -> u64 {
        let rtt = self.list.iter().find(|s| s.ip == ip).and_then(Server::rtt_ms).map_or(0, u64::from);
        (rtt * 3).clamp(HEDGE_MIN_MS, HEDGE_MAX_MS)
    }

    /// A query went to `ip`.
    pub fn asked(&mut self, now: u64, ip: IpAddr) {
        if let Some(s) = self.get(ip) {
            if let Some(at) = s.miss_at.get_mut(s.misses as usize) {
                *at = now;
            }
            s.misses += 1;
            s.asked += 1;
        }
    }

    /// A query counted by [`Self::asked`] was not sent after all.
    pub fn unsent(&mut self, ip: IpAddr) {
        if let Some(s) = self.get(ip) {
            s.misses = s.misses.saturating_sub(1);
            s.asked = s.asked.saturating_sub(1);
        }
    }

    /// `ip` answered query `id`, after `rtt` ms if that says something
    /// about its speed.
    pub fn answered(&mut self, now: u64, ip: IpAddr, id: u16, rtt: Option<u64>, refused: bool) {
        let Some(i) = self.list.iter().position(|s| s.ip == ip) else {
            return;
        };
        if i == self.preferred && !refused {
            self.proven = i;
        }
        let s = &mut self.list[i];
        s.answered += 1;
        s.misses = 0;
        if refused {
            s.refusals += 1;
            if s.refusals >= REFUSALS && self.order != Order::Fixed {
                s.mark_down(now);
            }
            return;
        }
        s.refusals = 0;
        s.down_until = 0;
        s.hold_ms = 0;
        let rtt = rtt.map(|r| r.min(60_000) as u32);
        if let Some(r) = rtt {
            if s.rtts.len() >= RTTS {
                s.rtts.remove(0);
            }
            s.rtts.push(r);
        }
        // Every server was down: the first to answer is the one to keep.
        if self.order == Order::Adaptive && self.list[self.preferred].is_down(now) {
            self.prefer(i);
        }
        let is_preferred = i == self.preferred;
        let Some(r) = &mut self.round else { return };
        if r.target == ip {
            r.warming = false;
        }
        if !is_preferred && r.target != ip {
            return;
        }
        if let Some(k) = r.open.iter().position(|p| p.id == id) {
            let Some(rtt) = rtt else {
                r.open.remove(k);
                return;
            };
            let p = &mut r.open[k];
            *(if is_preferred { &mut p.preferred } else { &mut p.other }) = Some(rtt.min(PAIR_MAX_MS));
            if let (Some(a), Some(b)) = (p.preferred, p.other) {
                r.open.remove(k);
                self.pair(now, a, b);
            }
        }
    }

    /// The connection to `ip` failed, or nothing can be sent to it.
    pub fn failed(&mut self, now: u64, ip: IpAddr) {
        if self.order == Order::Fixed {
            return;
        }
        if self.round.as_ref().is_some_and(|r| r.target == ip) {
            self.round = None;
        }
        if let Some(s) = self.get(ip) {
            s.mark_down(now);
        }
        self.refresh(now);
    }

    /// Queries to `ip` wait for its connection to open: they say nothing
    /// about its speed.
    pub fn connecting(&mut self, ip: IpAddr) {
        let preferred = self.ips.get(self.preferred) == Some(&ip);
        if let Some(r) = &mut self.round {
            if r.target == ip {
                r.warming = true;
                r.open.clear();
            } else if preferred {
                r.open.clear();
            }
        }
    }

    /// Query `id` goes to the preferred server `first` now: a server to
    /// send a copy to for measuring, if it is time for that.
    pub fn copy_to(&mut self, now: u64, id: u16, first: IpAddr) -> Option<IpAddr> {
        if self.still || self.order != Order::Adaptive || self.list.len() < 2 || self.ips.get(self.preferred) != Some(&first) {
            return None;
        }
        self.close_round(now);
        if self.round.is_none() {
            if now < *self.next_round.get_or_insert(now + ROUND_FIRST_MS) {
                return None;
            }
            // The one measured longest ago that is up.
            let (_, t) = self
                .list
                .iter()
                .enumerate()
                .filter(|(i, s)| *i != self.preferred && !s.is_down(now))
                .min_by_key(|(_, s)| s.measured_ms)?;
            let target = t.ip;
            self.round = Some(Round { target, started_ms: now, copies: 0, done: 0, warming: false, open: Vec::new() });
            if let Some(s) = self.get(target) {
                s.measured_ms = now.max(1);
            }
            let all = self.list.iter().enumerate().all(|(i, s)| i == self.preferred || s.pairs.len() >= PAIRS_MIN);
            self.next_round = Some(now + if all { ROUND_MS } else { ROUND_FIRST_MS });
        }
        let r = self.round.as_mut()?;
        if r.warming || r.copies >= ROUND_COPIES || r.done + r.open.len() >= ROUND_PAIRS {
            return None;
        }
        r.copies += 1;
        r.open.push(Pair { id, sent_ms: now, preferred: None, other: None });
        Some(r.target)
    }

    /// End the round if it is over; a side that never answered counts as
    /// slow.
    fn close_round(&mut self, now: u64) {
        let Some(r) = &mut self.round else { return };
        let late = |p: &Pair| now >= p.sent_ms + u64::from(PAIR_MAX_MS);
        let mut done = Vec::new();
        r.open.retain(|p| {
            if late(p) && (p.preferred.is_some() || p.other.is_some()) {
                done.push((p.preferred.unwrap_or(PAIR_MAX_MS), p.other.unwrap_or(PAIR_MAX_MS)));
            }
            !late(p)
        });
        let target = r.target;
        for (a, b) in done {
            if self.round.as_ref().is_none_or(|r| r.target != target) {
                return;
            }
            self.pair(now, a, b);
        }
        if self.round.as_ref().is_some_and(|r| {
            now >= r.started_ms + ROUND_LEN_MS || (r.open.is_empty() && (r.done >= ROUND_PAIRS || r.copies >= ROUND_COPIES))
        }) {
            self.round = None;
        }
    }

    /// A finished pair: `preferred` ms against `other` ms.
    fn pair(&mut self, now: u64, preferred: u32, other: u32) {
        let Some(r) = &mut self.round else { return };
        r.done += 1;
        let target = r.target;
        let Some(i) = self.list.iter().position(|s| s.ip == target) else {
            return;
        };
        let s = &mut self.list[i];
        if s.pairs.len() >= PAIRS {
            s.pairs.remove(0);
        }
        s.pairs.push((preferred, other));
        if s.pairs.len() < PAIRS_MIN || s.is_down(now) {
            return;
        }
        let p = median(s.pairs.iter().map(|x| x.0).collect());
        let o = median(s.pairs.iter().map(|x| x.1).collect());
        if o + FASTER_MS <= p && o * 5 <= p * 4 {
            self.prefer(i);
        }
    }

    pub fn status(&self, now: u64) -> Vec<ServerStatus> {
        let first = match self.order {
            Order::Adaptive => Some(self.preferred),
            Order::Strict => self.list.iter().position(|s| !s.is_down(now)).or(Some(0)),
            Order::Fixed => Some(0),
        };
        self.list
            .iter()
            .enumerate()
            .map(|(i, s)| ServerStatus {
                ip: s.ip,
                preferred: first == Some(i),
                down_ms: s.is_down(now).then(|| s.down_until - now),
                rtt_ms: s.rtt_ms(),
                asked: s.asked,
                answered: s.answered,
                failures: s.failures,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(9, 9, 9, n))
    }

    fn servers(n: u8) -> Servers {
        let mut s = Servers::default();
        s.set((1..=n).map(ip).collect());
        s
    }

    /// One query a second to the preferred server and its copies, where
    /// server `i` answers after `rtt[i - 1]` ms (0: never).
    fn run(s: &mut Servers, from: u64, secs: u64, rtt: &[u64]) {
        for t in 0..secs {
            let (now, id) = (from + t * 1000, t as u16);
            let first = s.next(now, &[], false).unwrap();
            s.asked(now, first);
            let mut to = alloc::vec![first];
            if let Some(c) = s.copy_to(now, id, first) {
                assert_ne!(c, first);
                s.asked(now, c);
                to.push(c);
            }
            to.sort_by_key(|&a| rtt[s.ips().iter().position(|&x| x == a).unwrap()]);
            for a in to {
                let ms = rtt[s.ips().iter().position(|&x| x == a).unwrap()];
                if ms > 0 {
                    s.answered(now + ms, a, id, Some(ms), false);
                }
            }
        }
    }

    #[test]
    fn three_misses_over_a_second_take_a_server_down_and_the_hold_doubles() {
        let mut s = servers(2);
        for t in [0, 10, 20] {
            assert_eq!(s.next(t, &[], false), Some(ip(1)));
            s.asked(t, ip(1));
        }
        assert_eq!(s.next(1019, &[], false), Some(ip(1)), "the last may yet be answered");
        assert_eq!(s.next(1020, &[], false), Some(ip(2)));
        assert_eq!((s.switches, s.status(1020)[0].down_ms), (1, Some(HOLD_MIN_MS)));
        // Adaptive: it stays with the second. Tried again, one miss is
        // enough and the hold is twice as long.
        assert_eq!(s.next(3500, &[], false), Some(ip(2)));
        s.asked(3500, ip(1));
        assert_eq!(s.next(4500, &[ip(2)], true), None);
        assert_eq!(s.status(4500)[0].down_ms, Some(2 * HOLD_MIN_MS));
        s.answered(4600, ip(1), 1, Some(10), false);
        assert_eq!(s.next(4600, &[ip(2)], true), Some(ip(1)), "an answer ends the hold");
    }

    #[test]
    fn answers_between_misses_keep_a_server_up() {
        let mut s = servers(2);
        for t in 0..50u64 {
            s.asked(t * 500, ip(1));
            if t % 3 == 2 {
                s.answered(t * 500 + 10, ip(1), 0, Some(10), false);
            }
            assert_eq!(s.next(t * 500 + 20, &[], false), Some(ip(1)));
        }
    }

    #[test]
    fn strict_returns_to_the_first_server() {
        let mut s = servers(2);
        s.set_order(Order::Strict);
        s.failed(0, ip(1));
        assert_eq!(s.next(10, &[], false), Some(ip(2)));
        assert_eq!(s.next(HOLD_MIN_MS, &[], false), Some(ip(1)));
        assert_eq!(s.copy_to(HOLD_MIN_MS, 1, ip(1)), None, "never measures");
    }

    #[test]
    fn with_every_server_down_they_are_still_asked() {
        let mut s = servers(2);
        s.failed(0, ip(1));
        s.failed(100, ip(2));
        assert_eq!(s.next(200, &[], true), None);
        assert_eq!(s.next(200, &[], false), Some(ip(1)), "the soonest to be tried again");
        assert_eq!(s.next(200, &[ip(1)], false), Some(ip(2)));
        assert_eq!(s.next(200, &[ip(1), ip(2)], false), None);
        s.reset();
        assert_eq!(s.next(200, &[ip(1)], true), Some(ip(2)));
    }

    #[test]
    fn a_server_that_refuses_is_left() {
        let mut s = servers(2);
        for t in 0..3 {
            assert_eq!(s.next(t, &[], false), Some(ip(1)));
            s.asked(t, ip(1));
            s.answered(t, ip(1), 0, None, true);
        }
        assert_eq!(s.next(3, &[], false), Some(ip(2)));
    }

    #[test]
    fn a_clearly_faster_server_is_preferred_a_slightly_faster_one_is_not() {
        let mut s = servers(3);
        run(&mut s, 0, 1200, &[14, 12, 13]);
        assert_eq!((s.next(1_200_000, &[], false), s.switches), (Some(ip(1)), 0));
        let mut s = servers(3);
        run(&mut s, 0, 1200, &[60, 55, 20]);
        assert_eq!((s.next(1_200_000, &[], false), s.switches), (Some(ip(3)), 1), "{s:?}");
    }

    #[test]
    fn the_response_time_follows_the_answers() {
        let mut s = servers(1);
        s.answered(0, ip(1), 0, Some(1500), false);
        for t in 0..3 {
            s.answered(t, ip(1), 0, Some(40 + t), false);
        }
        assert_eq!((s.status(60)[0].rtt_ms, s.hedge_ms(ip(1))), (Some(42), HEDGE_MIN_MS), "one slow answer does not count");
        for t in 0..9 {
            s.answered(t, ip(1), 0, Some(100), false);
        }
        assert_eq!((s.status(60)[0].rtt_ms, s.hedge_ms(ip(1))), (Some(100), 300));
    }

    #[test]
    fn measuring_costs_few_copies() {
        let mut s = servers(4);
        run(&mut s, 0, 6 * 3600, &[12, 12, 12, 12]);
        let st = s.status(0);
        let copies: u64 = st[1..].iter().map(|x| x.asked).sum();
        assert!(copies >= 3 * PAIRS_MIN as u64, "{copies}");
        assert!(copies * 50 < st[0].asked, "{copies} copies of {}", st[0].asked);
    }

    #[test]
    fn a_silent_server_is_never_preferred_for_speed() {
        let mut s = servers(2);
        run(&mut s, 0, 3600, &[300, 0]);
        assert_eq!((s.next(3_600_000, &[], false), s.switches), (Some(ip(1)), 0));
    }

    #[test]
    fn no_pairs_while_a_connection_opens() {
        let mut s = servers(2);
        assert_eq!(s.copy_to(0, 0, ip(1)), None, "not at once");
        let t = ROUND_FIRST_MS;
        assert_eq!(s.copy_to(t, 1, ip(1)), Some(ip(2)));
        s.connecting(ip(2));
        assert_eq!(s.copy_to(t + 1, 2, ip(1)), None, "warming");
        s.answered(t + 40, ip(2), 1, None, false);
        assert_eq!(s.copy_to(t + 41, 3, ip(1)), Some(ip(2)));
        s.answered(t + 50, ip(1), 3, Some(9), false);
        s.answered(t + 51, ip(2), 3, Some(10), false);
        assert_eq!(s.list[1].pairs, [(9, 10)]);
    }

    #[test]
    fn a_new_list_keeps_what_is_known_and_starts_at_its_first() {
        let mut s = servers(2);
        s.failed(0, ip(1));
        assert_eq!(s.next(1, &[], false), Some(ip(2)));
        s.set(alloc::vec![ip(3), ip(1), ip(3)]);
        assert_eq!(s.ips(), [ip(3), ip(1)]);
        assert_eq!(s.next(2, &[], false), Some(ip(3)));
        assert_eq!(s.next(2, &[ip(3)], true), None, "still down");
    }

    #[test]
    fn an_old_miss_and_a_burst_do_not_take_a_server_down() {
        let mut s = servers(2);
        s.asked(0, ip(1)); // lost, then nothing for ten minutes
        let t = 600_000;
        for k in 0..4 {
            assert_eq!(s.next(t + k, &[], false), Some(ip(1)));
            s.asked(t + k, ip(1));
        }
        s.answered(t + 20, ip(1), 1, Some(20), false);
        assert_eq!((s.next(t + 2000, &[], false), s.status(t)[0].failures), (Some(ip(1)), 0));
        // The same burst never answered: down after a second.
        for k in 0..3 {
            s.asked(t + 3000 + k, ip(1));
        }
        assert_eq!(s.next(t + 3900, &[], false), Some(ip(1)));
        assert_eq!(s.next(t + 4002, &[], false), Some(ip(2)));
    }
}
