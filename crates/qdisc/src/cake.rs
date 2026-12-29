//! CAKE core: FQ-CoDel plus what CAKE adds on top (docs/bufferbloat-cake.md §2).
//!
//! - **Set-associative flow hashing** (8 ways): a flow whose hash lands in
//!   an occupied bucket takes a free queue in the same set instead of
//!   sharing, so collisions between active flows are rare (counted in
//!   [`Cake::way_collisions`]).
//! - **Host isolation** ([`Isolation`]): fairness first between *hosts*,
//!   then between the flows of each host. A LAN host opening 8 downloads
//!   gets the same share as one opening a single download. CAKE's method:
//!   each host counts its **bulk** flows, and a flow's DRR quantum is
//!   divided by that count (in `Triple` mode by the larger of its source
//!   and destination host counts). Host identities come from the
//!   *internal* (pre-NAT) addresses ([`Packet::host_hashes`]).
//! - **COBALT** = CoDel + **BLUE** per flow. CoDel handles flows that respond
//!   to drops or ECN marks. BLUE handles the ones that don't: each time a
//!   flow overflows the queue its drop probability rises, and it falls
//!   again while the flow's queue runs empty. BLUE drops even ECN-capable
//!   packets (as CAKE does), so a sender that ignores marks, or whose marks
//!   are bleached on the path, is still contained.
//!
//! The flow lists (new/sparse first, then old/bulk), DRR, the
//! fattest-flow overflow drop and the slab storage are those of
//! [`crate::fq_codel`]. The CoDel part is RFC 8289 ([`crate::codel`]);
//! CAKE's COBALT variant differs in details (count decay, no MTU rule).
//! The ACK filter is [`crate::ack_filter`], ingress mode
//! [`crate::shaper::Shaper::ingress`]; DiffServ tins and rate-aware
//! targets come later.

use crate::codel::{MAX_PACKET, Params, Sojourn, Source, Vars};
use crate::fq_codel::{FlowQueue, FlowSource, NIL, Slab};
use crate::{Dequeue, Packet, Qdisc, Stats};
use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Which fairness CAKE enforces (CAKE's `flows`, `dual-srchost`,
/// `dual-dsthost`, `triple-isolate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// Per flow only (like FQ-CoDel, plus set-associative hashing).
    Flows,
    /// Per source host, then per flow (e.g. upload: per LAN host).
    DualSrcHost,
    /// Per destination host, then per flow (e.g. download: per LAN host).
    DualDstHost,
    /// Per source *and* destination host, then per flow. Works in both
    /// directions without knowing which side is the LAN. A flow's share is
    /// set by the busier of its two hosts, so many flows to *one* remote
    /// server (rare on the internet) are only flow-fair.
    Triple,
}

impl Isolation {
    fn src(self) -> bool {
        matches!(self, Self::DualSrcHost | Self::Triple)
    }
    fn dst(self) -> bool {
        matches!(self, Self::DualDstHost | Self::Triple)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CakeParams {
    /// CoDel parameters per flow; `max_packets` / `limit_bytes` are shared.
    pub codel: Params,
    /// Flow queues (a multiple of `ways`).
    pub flows: usize,
    /// Set associativity of the flow and host tables.
    pub ways: usize,
    /// Host table size (per direction).
    pub hosts: usize,
    pub quantum: u32,
    pub isolation: Isolation,
    /// BLUE for unresponsive flows (COBALT). `false` = CoDel only.
    pub blue: bool,
    /// Transmission time of a full-size packet at the shaped rate, for the
    /// flow-scaled CoDel target ([`Cake::target_ns`]); 0 = the fixed target.
    pub packet_time_ns: u64,
    /// Limit each flow to its share of the byte limit ([`Cake::flow_limit`]).
    pub flow_limit: bool,
    /// Seed for BLUE's random drops.
    pub seed: u64,
    /// CoDel intervals a flow must have been signalled (CoDel's dropping
    /// state) before its overflows raise BLUE's drop probability
    /// ([`Cake::drop_from_fattest`]). CoDel's interval is meant to cover
    /// the worst round trip, so a responsive sender reacts within one
    /// interval of a signal plus the queue's own delay: the default 2
    /// leaves room for both. 0 = every overflow counts (as in CAKE).
    pub blue_after: u32,
    /// Drop a queued pure TCP ACK that a newly queued one of the same
    /// connection makes redundant ([`crate::ack_filter`]). For the upload
    /// of an asymmetric line; off by default (as in CAKE).
    pub ack_filter: bool,
}

impl Default for CakeParams {
    fn default() -> Self {
        Self {
            codel: Params::default(),
            flows: 1024,
            ways: 8,
            hosts: 1024,
            quantum: MAX_PACKET as u32,
            isolation: Isolation::Triple,
            blue: true,
            packet_time_ns: 0,
            flow_limit: false,
            seed: 0x2545_f491_4f6c_dd1d,
            blue_after: 2,
            ack_filter: false,
        }
    }
}

/// BLUE drop probability steps, as fractions of 2^32 (CAKE's values:
/// +1/256 per overflow event, -1/4096 per empty event, at most once per
/// `target`).
const BLUE_INC: u32 = 1 << 24;
const BLUE_DEC: u32 = 1 << 20;

/// Packets of a flow the ACK filter looks at per enqueue (bounds the work;
/// a backlogged ACK flow stays far shorter than this when filtered).
const ACK_SCAN: usize = 64;

/// The least [`Cake::flow_limit`] leaves a bulk flow (three packets behind a
/// lost one trigger a fast retransmit) and any other flow (a new TCP
/// connection's first window, RFC 6928).
const FLOW_MIN_BULK: usize = 4 * MAX_PACKET;
const FLOW_MIN_NEW: usize = 10 * MAX_PACKET;

#[derive(Clone, Copy, Debug, Default)]
struct Blue {
    p_drop: u32,
    timer: u64,
}

impl Blue {
    fn queue_full(&mut self, now: u64, target: u64) {
        if now.saturating_sub(self.timer) > target {
            self.p_drop = self.p_drop.saturating_add(BLUE_INC);
            self.timer = now;
        }
    }
    fn queue_empty(&mut self, now: u64, target: u64) {
        if self.p_drop > 0 && now.saturating_sub(self.timer) > target {
            self.p_drop = self.p_drop.saturating_sub(BLUE_DEC);
            self.timer = now;
        }
    }
    /// The queue was empty from `since` until now: what as many
    /// [`Self::queue_empty`] would have taken off, one per `target`.
    fn was_idle(&mut self, since: u64, now: u64, target: u64) {
        if self.p_drop > 0 {
            let steps = now.saturating_sub(since.max(self.timer)) / target.max(1);
            self.p_drop = self.p_drop.saturating_sub(steps.saturating_mul(BLUE_DEC as u64).min(u32::MAX as u64) as u32);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    None,
    New,
    Old,
}

struct Flow {
    q: FlowQueue,
    deficit: i32,
    list: List,
    /// Went into debt since it became active: counts in its hosts' `bulk`,
    /// which share out the rate ([`Cake::quantum_for`]).
    bulk: bool,
    /// Went into debt with packets left: builds a queue, so it counts for
    /// the target and the flow limit. A light flow in debt for its one
    /// packet does not, but takes its part of the host's share all the same.
    heavy: bool,
    tag: u32,
    /// Packets here of flows that found no queue of their own (their hash
    /// is not `tag`).
    guests: u32,
    /// When the flow last left the lists.
    idle_since: u64,
    /// Host table slots while active (NIL if not isolated by that side).
    src: u32,
    dst: u32,
    vars: Vars,
    blue: Blue,
}

#[derive(Clone, Copy, Debug, Default)]
struct Host {
    tag: u32,
    /// Active flows of this host.
    refs: u32,
    /// Bulk flows of this host (≤ refs), and the heavy ones of them.
    bulk: u32,
    heavy: u32,
}

/// Spread a hash before bucketing (host hashes may be only 16 bits wide).
fn spread(h: u32) -> u32 {
    let x = h.wrapping_mul(0x9e37_79b1);
    x ^ (x >> 15)
}

/// Set-associative lookup: the way holding `tag`, else a free way (marked
/// with `tag`; `true` = newly assigned), else a shared way (collision).
/// `stay`: the shared way still holds something of this one, so it goes
/// there although another way is free by now.
fn lookup(
    ways: usize,
    len: usize,
    tag: u32,
    tag_of: impl Fn(usize) -> u32,
    free: impl Fn(usize) -> bool,
    stay: impl Fn(usize) -> bool,
) -> (usize, Assign) {
    let sets = (len / ways).max(1);
    let h = spread(tag) as usize;
    let base = (h % sets) * ways;
    let set = base..(base + ways).min(len);
    if let Some(i) = set.clone().find(|&i| tag_of(i) == tag) {
        return (i, Assign::Same);
    }
    let shared = base + (h / sets) % (set.len().max(1));
    if !stay(shared)
        && let Some(i) = set.clone().find(|&i| free(i))
    {
        return (i, Assign::New);
    }
    (shared, Assign::Collision)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assign {
    Same,
    New,
    Collision,
}

pub struct Cake<P> {
    p: CakeParams,
    slab: Slab<P>,
    flows: Vec<Flow>,
    src_hosts: Vec<Host>,
    dst_hosts: Vec<Host>,
    new_flows: VecDeque<u32>,
    old_flows: VecDeque<u32>,
    packets: usize,
    bytes: usize,
    /// Heavy flows (`Flow::heavy`) of all hosts.
    heavy_flows: u32,
    /// Hosts with heavy flows (source, destination).
    heavy_hosts: [u32; 2],
    stats: Stats,
    soj: Sojourn,
    rng: u64,
    /// Times a flow became active (diagnostics).
    pub new_flow_count: u64,
    /// Overflow drops taken from the fattest flow (subset of `dropped`).
    pub overflow_drops: u64,
    /// Drops at a flow's own limit (subset of `dropped`).
    pub flow_limit_drops: u64,
    /// Drops by BLUE (subset of `dropped` and `aqm_actions`).
    pub blue_drops: u64,
    /// Flows that had to share a queue because their set was full.
    pub way_collisions: u64,
    /// Redundant ACKs dropped by the ACK filter (subset of `dropped`; not
    /// AQM actions).
    pub ack_drops: u64,
    /// Turns of the flow lists (the tests' measure of a dequeue's work).
    #[cfg(test)]
    rotations: u64,
    /// No [`Self::skip_rounds`]: the plain DRR it must equal.
    #[cfg(test)]
    single_rounds: bool,
}

impl<P: Packet> Cake<P> {
    pub fn new(p: CakeParams) -> Self {
        let ways = p.ways.clamp(1, 64);
        let flows = p.flows.clamp(1, NIL as usize - 1).div_ceil(ways) * ways;
        let hosts = p.hosts.clamp(1, 1 << 16).div_ceil(ways) * ways;
        Self {
            slab: Slab::new(p.codel.max_packets),
            flows: (0..flows)
                .map(|_| Flow {
                    q: FlowQueue::EMPTY,
                    deficit: 0,
                    list: List::None,
                    bulk: false,
                    heavy: false,
                    tag: 0,
                    guests: 0,
                    idle_since: 0,
                    src: NIL,
                    dst: NIL,
                    vars: Vars::default(),
                    blue: Blue::default(),
                })
                .collect(),
            src_hosts: alloc::vec![Host::default(); hosts],
            dst_hosts: alloc::vec![Host::default(); hosts],
            new_flows: VecDeque::with_capacity(flows),
            old_flows: VecDeque::with_capacity(flows),
            packets: 0,
            bytes: 0,
            heavy_flows: 0,
            heavy_hosts: [0; 2],
            stats: Stats::default(),
            soj: Sojourn::default(),
            rng: p.seed | 1,
            new_flow_count: 0,
            overflow_drops: 0,
            flow_limit_drops: 0,
            blue_drops: 0,
            way_collisions: 0,
            ack_drops: 0,
            #[cfg(test)]
            rotations: 0,
            #[cfg(test)]
            single_rounds: false,
            p: CakeParams {
                flows,
                hosts,
                ways,
                ..p
            },
        }
    }

    pub fn params(&self) -> &CakeParams {
        &self.p
    }

    /// Switch the ACK filter (a live shaping change).
    pub fn set_ack_filter(&mut self, on: bool) {
        self.p.ack_filter = on;
    }

    /// ACK filter: the packet just queued at the tail of flow `fi` is a
    /// pure ACK. If at least two queued ACKs (within the first
    /// [`ACK_SCAN`] packets) are redundant to it, drop the oldest of them.
    /// Like CAKE's conservative mode: one per enqueue, and one older ACK
    /// always stays next to the new one, so a backlogged ACK flow keeps
    /// two ACKs queued instead of a growing line of them.
    fn filter_ack(&mut self, fi: usize) {
        let q = self.flows[fi].q;
        let tail = q.tail();
        let Some(new) = self.slab.get(tail).and_then(|(p, _)| p.pure_ack()) else {
            return;
        };
        let (mut prev, mut i) = (NIL, q.head());
        let (mut oldest, mut redundant) = (None, 0);
        for _ in 0..ACK_SCAN {
            if i == tail || i == NIL {
                break;
            }
            let Some((p, next)) = self.slab.get(i) else {
                break;
            };
            if p.pure_ack().is_some_and(|old| crate::ack_filter::supersedes(new, old)) {
                redundant += 1;
                oldest = oldest.or(Some((prev, i)));
            }
            (prev, i) = (i, next);
        }
        let (Some((prev, i)), 2..) = (oldest, redundant) else {
            return;
        };
        let f = &mut self.flows[fi];
        if let Some(p) = f.q.unlink(&mut self.slab, prev, i) {
            f.guests -= u32::from(p.flow_hash() != f.tag);
            self.packets -= 1;
            self.bytes -= p.len_bytes();
            self.stats.dropped += 1;
            self.ack_drops += 1;
        }
    }

    /// Change the byte limit in place (a live shaping change). A backlog
    /// above a smaller limit is trimmed here, from the fattest flow as on
    /// any overflow (but BLUE does not hold it against that flow). Not left
    /// to the next enqueues: a flow at its own limit is refused before.
    pub fn set_limit_bytes(&mut self, bytes: usize) {
        self.p.codel.limit_bytes = bytes;
        while self.bytes > bytes && self.evict(false).is_some() {}
    }

    /// Set [`CakeParams::packet_time_ns`] (the shaped rate changed).
    pub fn set_packet_time_ns(&mut self, ns: u64) {
        self.p.packet_time_ns = ns;
    }

    /// CoDel's target now: the configured one, or two full-size packets
    /// per bulk flow with a queue (`Flow::heavy`) (and one more) if that takes longer at the shaped
    /// rate, up to half of the byte limit's time (above it overflow would
    /// decide instead of CoDel). With `n` bulk flows a flow sends one
    /// packet per round of `n`, so at 18 Mbit/s and 16 flows its second
    /// queued packet waits 11 ms however little it sends: against a fixed
    /// 5 ms target CoDel then drops from flows already at their smallest
    /// window, and that loss makes macOS resend its whole send buffer
    /// (docs/bufferbloat-cake.md). Linux scales the target by the bulk
    /// flows in ingress mode only.
    pub fn target_ns(&self) -> u64 {
        let c = &self.p.codel;
        let packets = (2 * self.heavy_flows as u64 + 1).min((c.limit_bytes / MAX_PACKET / 2) as u64);
        c.target_ns.max(self.p.packet_time_ns.saturating_mul(packets))
    }

    /// Switch [`CakeParams::flow_limit`] (a live shaping change).
    pub fn set_flow_limit(&mut self, on: bool) {
        self.p.flow_limit = on;
    }

    /// The most bytes active flow `fi` may have queued: its share of the
    /// byte limit. Then no flow waits longer than the limit's time,
    /// however much it sends at once; without it a burst into one of `n`
    /// flows waits up to `n` times that, as the flow gets only `1/n` of
    /// the rate (docs/bufferbloat-cake.md, "Many uploads").
    ///
    /// The share is DRR's among the flows with a queue: a flow weighs
    /// `1 / load` (`load`: the heavy flows of its busier host), and all
    /// weights together are at most the heavy hosts of either isolated side.
    fn flow_limit(&self, fi: usize) -> usize {
        let f = &self.flows[fi];
        let extra = u32::from(!f.heavy); // it counts as a heavy flow here
        let (mut load, mut weights) = (1, self.heavy_flows + extra);
        for (t, i, hosts) in [
            (&self.src_hosts, f.src, self.heavy_hosts[0]),
            (&self.dst_hosts, f.dst, self.heavy_hosts[1]),
        ] {
            if let Some(h) = t.get(i as usize) {
                load = load.max(h.heavy + extra);
                weights = weights.min(hosts + u32::from(h.heavy == 0));
            }
        }
        let share = self.p.codel.limit_bytes / (load as usize * weights.max(1) as usize);
        share.max(if f.heavy { FLOW_MIN_BULK } else { FLOW_MIN_NEW })
    }

    /// Whether `n` more bytes take flow `fi` over [`Cake::flow_limit`]: the
    /// new packet is then refused, not the oldest dropped. The front of a
    /// burst is what the receiver lacks (macOS in loss recovery resends from
    /// the first missing byte on). BLUE as in [`Cake::drop_from_fattest`].
    fn flow_full(&mut self, fi: usize, n: usize, now: u64) -> bool {
        let f = &self.flows[fi];
        // An idle flow has nothing queued, and no hosts to share with yet.
        if !self.p.flow_limit || f.list == List::None || f.q.bytes + n <= self.flow_limit(fi) {
            return false;
        }
        self.note_overflow(fi, now);
        self.stats.dropped += 1;
        self.flow_limit_drops += 1;
        true
    }

    /// Tell BLUE that flow `fi` overflowed ([`Cake::drop_from_fattest`]).
    fn note_overflow(&mut self, fi: usize, now: u64) {
        let target = self.p.codel.target_ns;
        let after = self.p.blue_after as u64 * self.p.codel.interval_ns;
        let f = &mut self.flows[fi];
        if self.p.blue && (after == 0 || f.vars.signalling_for(now).is_some_and(|d| d >= after)) {
            f.blue.queue_full(now, target);
        }
    }

    /// Sojourn time of the last dequeued packet (diagnostics).
    pub fn last_sojourn_ns(&self) -> u64 {
        self.soj.last_ns
    }

    /// Largest sojourn time since the previous call (resets it).
    pub fn take_max_sojourn_ns(&mut self) -> u64 {
        core::mem::take(&mut self.soj.max_ns)
    }

    /// Flows on the (new, old) lists.
    pub fn active_flows(&self) -> (usize, usize) {
        (self.new_flows.len(), self.old_flows.len())
    }

    /// Hosts with active flows: (source, destination). O(hosts).
    pub fn active_hosts(&self) -> (usize, usize) {
        let n = |t: &[Host]| t.iter().filter(|h| h.refs > 0).count();
        (n(&self.src_hosts), n(&self.dst_hosts))
    }

    fn random(&mut self) -> u32 {
        // xorshift64*
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        (self.rng.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    /// The queue for a flow; `now` ages the state it had when it went idle.
    fn flow_slot(&mut self, hash: u32, now: u64) -> usize {
        let flows = &self.flows;
        let (i, how) = lookup(
            self.p.ways,
            flows.len(),
            hash,
            |i| flows[i].tag,
            |i| flows[i].list == List::None,
            // Behind its own packets, or they would arrive out of order.
            |i| flows[i].guests > 0,
        );
        match how {
            Assign::Same => {
                let target = self.p.codel.target_ns;
                let f = &mut self.flows[i];
                if f.list == List::None {
                    f.blue.was_idle(f.idle_since, now, target);
                }
            }
            Assign::New => {
                // A queue changes owner: the old flow's AQM state is not ours.
                let f = &mut self.flows[i];
                f.tag = hash;
                f.vars = Vars::default();
                f.blue = Blue::default();
            }
            Assign::Collision => self.way_collisions += 1,
        }
        i
    }

    fn host_slot(table: &mut [Host], ways: usize, hash: u32) -> u32 {
        let (i, how) = lookup(
            ways,
            table.len(),
            hash,
            |i| {
                if table[i].refs > 0 {
                    table[i].tag
                } else {
                    !hash
                }
            },
            |i| table[i].refs == 0,
            |_| false,
        );
        if how == Assign::New {
            table[i] = Host {
                tag: hash,
                refs: 0,
                bulk: 0,
                heavy: 0,
            };
        }
        table[i].refs += 1;
        i as u32
    }

    /// Quantum for `fi` this round: `quantum / bulk flows of its busiest host`.
    fn quantum_for(&self, fi: usize) -> i32 {
        let f = &self.flows[fi];
        let load = |t: &[Host], i: u32| t.get(i as usize).map_or(0, |h| h.bulk);
        let host_load = load(&self.src_hosts, f.src)
            .max(load(&self.dst_hosts, f.dst))
            .max(1);
        (self.p.quantum / host_load).max(1) as i32
    }

    /// A whole round found every flow in debt: give each the quanta of all
    /// further rounds like it but the last at once. A flow of a host with
    /// 300 gets 5 bytes a round, and 300 rounds of 300 flows for one packet
    /// took 0.2 ms, the port's lock held. The order and the shares stay
    /// those of the single rounds: nothing changes the loads in between.
    fn skip_rounds(&mut self) {
        #[cfg(test)]
        if self.single_rounds {
            return;
        }
        let rounds = |s: &Self, fi: u32| -s.flows[fi as usize].deficit / s.quantum_for(fi as usize);
        let Some(n) = self.old_flows.iter().map(|&fi| rounds(self, fi)).min().filter(|&n| n > 0) else {
            return;
        };
        for k in 0..self.old_flows.len() {
            let fi = self.old_flows[k] as usize;
            // At most back to 0: no overflow.
            self.flows[fi].deficit += n * self.quantum_for(fi);
        }
    }

    fn activate(&mut self, fi: usize, hashes: (u32, u32)) {
        let ways = self.p.ways;
        let iso = self.p.isolation;
        let src = if iso.src() {
            Self::host_slot(&mut self.src_hosts, ways, hashes.0)
        } else {
            NIL
        };
        let dst = if iso.dst() {
            Self::host_slot(&mut self.dst_hosts, ways, hashes.1)
        } else {
            NIL
        };
        let f = &mut self.flows[fi];
        f.src = src;
        f.dst = dst;
        f.list = List::New;
        f.bulk = false;
        self.flows[fi].deficit = self.quantum_for(fi);
        self.new_flows.push_back(fi as u32);
        self.new_flow_count += 1;
    }

    /// Flow `fi` went into debt (`heavy`: with packets left).
    fn set_bulk(&mut self, fi: usize, heavy: bool) {
        let f = &mut self.flows[fi];
        let (bulk, heavy) = (!f.bulk, heavy && !f.heavy);
        if !bulk && !heavy {
            return;
        }
        f.bulk = true;
        f.heavy |= heavy;
        self.heavy_flows += u32::from(heavy);
        let [src, dst] = &mut self.heavy_hosts;
        for (t, i, hosts) in [(&mut self.src_hosts, f.src, src), (&mut self.dst_hosts, f.dst, dst)] {
            if let Some(h) = t.get_mut(i as usize) {
                *hosts += u32::from(heavy && h.heavy == 0);
                h.bulk += u32::from(bulk);
                h.heavy += u32::from(heavy);
            }
        }
    }

    fn deactivate(&mut self, fi: usize, now: u64) {
        let f = &mut self.flows[fi];
        let (bulk, heavy) = (core::mem::take(&mut f.bulk), core::mem::take(&mut f.heavy));
        self.heavy_flows -= u32::from(heavy);
        let [src, dst] = &mut self.heavy_hosts;
        for (t, i, hosts) in [(&mut self.src_hosts, f.src, src), (&mut self.dst_hosts, f.dst, dst)] {
            if let Some(h) = t.get_mut(i as usize) {
                h.refs -= 1;
                h.bulk -= u32::from(bulk);
                h.heavy -= u32::from(heavy);
                *hosts -= u32::from(heavy && h.heavy == 0);
            }
        }
        f.src = NIL;
        f.dst = NIL;
        f.list = List::None;
        f.idle_since = now;
    }

    /// Head-drop from the flow with the most of what ran out: `by_packets`
    /// slots (a flood of small packets fills those with few bytes), else
    /// bytes.
    fn evict(&mut self, by_packets: bool) -> Option<(usize, P)> {
        let (fi, fat) = self.flows.iter_mut().enumerate().max_by_key(|(_, f)| f.q.size(by_packets))?;
        let (p, _) = fat.q.pop(&mut self.slab)?;
        fat.guests -= u32::from(p.flow_hash() != fat.tag);
        self.packets -= 1;
        self.bytes -= p.len_bytes();
        self.stats.dropped += 1;
        self.overflow_drops += 1;
        Some((fi, p))
    }

    /// [`Cake::evict`] for a packet that needs room. BLUE notes it
    /// only for a flow CoDel has been signalling for
    /// [`CakeParams::blue_after`]
    /// intervals: one that had time to slow down and didn't. A TCP flow in
    /// slow start overflows before CoDel's first signal has reached its
    /// sender (CoDel waits an interval, the sender reacts a round trip
    /// later); counting that against it would make BLUE drop its packets
    /// for seconds after it has already backed off (CAKE counts every
    /// overflow, but its default buffer is large enough that slow start
    /// rarely overflows it).
    fn drop_from_fattest(&mut self, now: u64) -> Option<P> {
        let (fi, p) = self.evict(self.packets >= self.p.codel.max_packets)?;
        self.note_overflow(fi, now);
        Some(p)
    }

    /// CoDel-dequeue from flow `fi` (drops/marks counted in the stats).
    fn codel_dequeue(&mut self, fi: usize, now: u64) -> Option<P> {
        let codel = Params { target_ns: self.target_ns(), ..self.p.codel };
        let f = &mut self.flows[fi];
        let mut src = FlowSource {
            slab: &mut self.slab,
            q: &mut f.q,
            packets: &mut self.packets,
            bytes: &mut self.bytes,
        };
        let mut src = Guests { src: &mut src, tag: f.tag, guests: &mut f.guests };
        f.vars
            .dequeue(&mut src, &codel, &mut self.stats, &mut self.soj, now)
    }
}

/// Counts a flow's guests ([`Flow::guests`]) as they leave.
struct Guests<'a, S> {
    src: &'a mut S,
    tag: u32,
    guests: &'a mut u32,
}

impl<P: Packet, S: Source<P>> Source<P> for Guests<'_, S> {
    fn pop(&mut self) -> Option<(P, u64)> {
        let (p, ts) = self.src.pop()?;
        *self.guests -= u32::from(p.flow_hash() != self.tag);
        Some((p, ts))
    }
    fn backlog_bytes(&self) -> usize {
        self.src.backlog_bytes()
    }
}

impl<P: Packet> Qdisc<P> for Cake<P> {
    fn enqueue(&mut self, p: P, now_ns: u64) -> Result<(), P> {
        let n = p.len_bytes();
        let (max_packets, limit_bytes) = (self.p.codel.max_packets, self.p.codel.limit_bytes);
        if n > limit_bytes || max_packets == 0 {
            self.stats.dropped += 1;
            return Err(p);
        }
        let hash = p.flow_hash();
        let fi = self.flow_slot(hash, now_ns);
        if self.flow_full(fi, n, now_ns) {
            return Err(p);
        }
        let mut rejected = None;
        while self.packets >= max_packets || self.bytes + n > limit_bytes {
            match self.drop_from_fattest(now_ns) {
                Some(d) => rejected = Some(d),
                None => break,
            }
        }
        let hashes = p.host_hashes();
        let slot = match self.slab.alloc(p, now_ns) {
            Ok(slot) => slot,
            Err(p) => {
                self.stats.dropped += 1;
                return Err(p);
            }
        };
        let f = &mut self.flows[fi];
        f.guests += u32::from(f.tag != hash);
        f.q.push(&mut self.slab, slot, n);
        self.packets += 1;
        self.bytes += n;
        self.stats.enqueued += 1;
        if self.p.ack_filter {
            self.filter_ack(fi);
        }
        if self.flows[fi].list == List::None {
            self.activate(fi, hashes);
        }
        match rejected {
            Some(d) => Err(d),
            None => Ok(()),
        }
    }

    fn dequeue(&mut self, now: u64) -> Dequeue<P> {
        let target = self.p.codel.target_ns;
        // Flows turned away in a row for being in debt.
        let mut in_debt = 0;
        loop {
            let (fi, from_new) = match (self.new_flows.front(), self.old_flows.front()) {
                (Some(&f), _) => (f as usize, true),
                (None, Some(&f)) => (f as usize, false),
                (None, None) => return Dequeue::Empty,
            };
            #[cfg(test)]
            {
                self.rotations += 1;
            }
            if self.flows[fi].deficit <= 0 {
                // Used its quantum: next round at the back of the old list,
                // with a quantum scaled to its host.
                self.set_bulk(fi, self.flows[fi].q.head() != NIL);
                let q = self.quantum_for(fi);
                let f = &mut self.flows[fi];
                f.deficit += q;
                f.list = List::Old;
                if from_new {
                    self.new_flows.pop_front();
                } else {
                    self.old_flows.pop_front();
                }
                self.old_flows.push_back(fi as u32);
                in_debt += 1;
                // Two rounds: mostly somebody may send within the second, and
                // looking for rounds to skip costs one.
                if !from_new && in_debt > 2 * self.old_flows.len() {
                    self.skip_rounds();
                    in_debt = 0;
                }
                continue;
            }
            in_debt = 0;
            match self.codel_dequeue(fi, now) {
                Some(pkt) => {
                    let p_drop = self.flows[fi].blue.p_drop;
                    // Not a flow's last packet: with nothing behind it, its
                    // sender learns of the loss only by a timeout.
                    let more = self.flows[fi].q.head() != NIL;
                    if self.p.blue && p_drop > 0 && more && self.random() < p_drop {
                        self.stats.dropped += 1;
                        self.stats.aqm_actions += 1;
                        self.blue_drops += 1;
                        drop(pkt);
                        continue;
                    }
                    self.flows[fi].deficit -= pkt.len_bytes() as i32;
                    self.stats.dequeued += 1;
                    return Dequeue::Packet(pkt);
                }
                None => {
                    self.flows[fi].blue.queue_empty(now, target);
                    if from_new {
                        self.new_flows.pop_front();
                    } else {
                        self.old_flows.pop_front();
                    }
                    if from_new && !self.old_flows.is_empty() {
                        // Not bulk: it ran dry within its quantum. It waits
                        // one round on the old list so it can't stay "new".
                        self.old_flows.push_back(fi as u32);
                        self.flows[fi].list = List::Old;
                    } else {
                        self.deactivate(fi, now);
                    }
                }
            }
        }
    }

    fn has_room(&self) -> bool {
        self.packets < self.p.codel.max_packets
            && self.bytes + MAX_PACKET <= self.p.codel.limit_bytes
    }

    fn stats(&self) -> Stats {
        Stats {
            backlog_packets: self.packets,
            backlog_bytes: self.bytes,
            ..self.stats
        }
    }
}

#[cfg(test)]
mod tests;
