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

use crate::codel::{MAX_PACKET, Params, Sojourn, Vars};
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
    /// Counted as a bulk flow of its hosts.
    bulk: bool,
    tag: u32,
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
    /// Bulk flows of this host (≤ refs).
    bulk: u32,
}

/// Spread a hash before bucketing (host hashes may be only 16 bits wide).
fn spread(h: u32) -> u32 {
    let x = h.wrapping_mul(0x9e37_79b1);
    x ^ (x >> 15)
}

/// Set-associative lookup: the way holding `tag`, else a free way (marked
/// with `tag`; `true` = newly assigned), else a shared way (collision).
fn lookup(
    ways: usize,
    len: usize,
    tag: u32,
    tag_of: impl Fn(usize) -> u32,
    free: impl Fn(usize) -> bool,
) -> (usize, Assign) {
    let sets = (len / ways).max(1);
    let h = spread(tag) as usize;
    let base = (h % sets) * ways;
    let set = base..(base + ways).min(len);
    if let Some(i) = set.clone().find(|&i| tag_of(i) == tag) {
        return (i, Assign::Same);
    }
    if let Some(i) = set.clone().find(|&i| free(i)) {
        return (i, Assign::New);
    }
    (base + (h / sets) % (set.len().max(1)), Assign::Collision)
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
    /// Bulk flows (`Flow::bulk`) of all hosts.
    bulk_flows: u32,
    /// Hosts with bulk flows (source, destination).
    bulk_hosts: [u32; 2],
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
                    tag: 0,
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
            bulk_flows: 0,
            bulk_hosts: [0; 2],
            stats: Stats::default(),
            soj: Sojourn::default(),
            rng: p.seed | 1,
            new_flow_count: 0,
            overflow_drops: 0,
            flow_limit_drops: 0,
            blue_drops: 0,
            way_collisions: 0,
            ack_drops: 0,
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
        if let Some(p) = self.flows[fi].q.unlink(&mut self.slab, prev, i) {
            self.packets -= 1;
            self.bytes -= p.len_bytes();
            self.stats.dropped += 1;
            self.ack_drops += 1;
        }
    }

    /// Change the byte limit in place (a live shaping change). A backlog
    /// above a smaller limit is trimmed by the next enqueues, from the
    /// fattest flow as on any overflow.
    pub fn set_limit_bytes(&mut self, bytes: usize) {
        self.p.codel.limit_bytes = bytes;
    }

    /// Set [`CakeParams::packet_time_ns`] (the shaped rate changed).
    pub fn set_packet_time_ns(&mut self, ns: u64) {
        self.p.packet_time_ns = ns;
    }

    /// CoDel's target now: the configured one, or two full-size packets
    /// per bulk flow (and one more) if that takes longer at the shaped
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
        let packets = (2 * self.bulk_flows as u64 + 1).min((c.limit_bytes / MAX_PACKET / 2) as u64);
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
    /// The share is DRR's: a flow weighs `1 / load` (`load`: the bulk flows
    /// of its busier host, [`Cake::quantum_for`]), and all weights together
    /// are at most the bulk hosts of either isolated side.
    fn flow_limit(&self, fi: usize) -> usize {
        let f = &self.flows[fi];
        let extra = u32::from(!f.bulk); // it counts as a bulk flow here
        let (mut load, mut weights) = (1, self.bulk_flows + extra);
        for (t, i, hosts) in [
            (&self.src_hosts, f.src, self.bulk_hosts[0]),
            (&self.dst_hosts, f.dst, self.bulk_hosts[1]),
        ] {
            if let Some(h) = t.get(i as usize) {
                load = load.max(h.bulk + extra);
                weights = weights.min(hosts + u32::from(h.bulk == 0));
            }
        }
        let share = self.p.codel.limit_bytes / (load as usize * weights.max(1) as usize);
        share.max(if f.bulk { FLOW_MIN_BULK } else { FLOW_MIN_NEW })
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

    fn flow_slot(&mut self, hash: u32) -> usize {
        let flows = &self.flows;
        let (i, how) = lookup(
            self.p.ways,
            flows.len(),
            hash,
            |i| flows[i].tag,
            |i| flows[i].list == List::None,
        );
        match how {
            Assign::Same => {}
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
        );
        if how == Assign::New {
            table[i] = Host {
                tag: hash,
                refs: 0,
                bulk: 0,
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

    fn set_bulk(&mut self, fi: usize, bulk: bool) {
        let f = &mut self.flows[fi];
        if f.bulk == bulk {
            return;
        }
        f.bulk = bulk;
        self.bulk_flows = if bulk { self.bulk_flows + 1 } else { self.bulk_flows - 1 };
        let [src, dst] = &mut self.bulk_hosts;
        for (t, i, hosts) in [(&mut self.src_hosts, f.src, src), (&mut self.dst_hosts, f.dst, dst)] {
            if let Some(h) = t.get_mut(i as usize) {
                if bulk {
                    *hosts += u32::from(h.bulk == 0);
                    h.bulk += 1;
                } else {
                    h.bulk -= 1;
                    *hosts -= u32::from(h.bulk == 0);
                }
            }
        }
    }

    fn deactivate(&mut self, fi: usize) {
        self.set_bulk(fi, false);
        let f = &mut self.flows[fi];
        for (t, i) in [(&mut self.src_hosts, f.src), (&mut self.dst_hosts, f.dst)] {
            if let Some(h) = t.get_mut(i as usize) {
                h.refs -= 1;
            }
        }
        f.src = NIL;
        f.dst = NIL;
        f.list = List::None;
    }

    /// Head-drop from the flow with the most bytes queued. BLUE notes it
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
        let (fi, fat) = self.flows.iter_mut().enumerate().max_by_key(|(_, f)| f.q.bytes)?;
        let (p, _) = fat.q.pop(&mut self.slab)?;
        self.note_overflow(fi, now);
        self.packets -= 1;
        self.bytes -= p.len_bytes();
        self.stats.dropped += 1;
        self.overflow_drops += 1;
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
        f.vars
            .dequeue(&mut src, &codel, &mut self.stats, &mut self.soj, now)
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
        let fi = self.flow_slot(p.flow_hash());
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
        self.flows[fi].q.push(&mut self.slab, slot, n);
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
        loop {
            let (fi, from_new) = match (self.new_flows.front(), self.old_flows.front()) {
                (Some(&f), _) => (f as usize, true),
                (None, Some(&f)) => (f as usize, false),
                (None, None) => return Dequeue::Empty,
            };
            if self.flows[fi].deficit <= 0 {
                // Used its quantum: it is a bulk flow; next round at the
                // back of the old list, with a quantum scaled to its host.
                self.set_bulk(fi, true);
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
                continue;
            }
            match self.codel_dequeue(fi, now) {
                Some(pkt) => {
                    let p_drop = self.flows[fi].blue.p_drop;
                    if self.p.blue && p_drop > 0 && self.random() < p_drop {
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
                        self.deactivate(fi);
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
mod tests {
    extern crate std;
    use super::*;
    use crate::fq_codel::{FqCodel, FqParams};
    use crate::testutil::*;
    use alloc::vec;

    fn big() -> Params {
        Params {
            max_packets: 10_000,
            limit_bytes: 100 << 20,
            ..Params::default()
        }
    }

    fn cake(isolation: Isolation, codel: Params) -> Cake<Pkt> {
        Cake::new(CakeParams {
            codel,
            isolation,
            ..CakeParams::default()
        })
    }

    fn host_pkt(flow: u32, src: u32, dst: u32, seq: u64) -> Pkt {
        let mut p = pkt(flow, 1500, seq);
        p.src_host = src;
        p.dst_host = dst;
        p
    }

    /// `flows` flows, each keeping `depth` packets queued, over an 18 Mbit/s
    /// link for 2 s: (AQM drops, longest wait in ms).
    fn standing(flows: u32, depth: usize, scaled: bool) -> (u64, u64) {
        let t = 681_778; // 1534 bytes at 18 Mbit/s
        let mut q = Cake::new(CakeParams {
            packet_time_ns: if scaled { t } else { 0 },
            codel: big(),
            ..CakeParams::default()
        });
        let mk = |f| host_pkt(f, 1, 100 + f, 0);
        for _ in 0..depth {
            for f in 0..flows {
                q.enqueue(mk(f), 0).unwrap();
            }
        }
        let mut now = 0;
        while now < 2000 * MS {
            now += t;
            let before = q.stats().dropped;
            let p = take(&mut q, now).unwrap();
            q.enqueue(mk(p.flow), now).unwrap();
            // The sender replaces what was dropped (from some flow).
            for _ in before..q.stats().dropped {
                q.enqueue(mk(p.flow), now).unwrap();
            }
        }
        (q.stats().aqm_actions, q.take_max_sojourn_ns() / MS)
    }

    #[test]
    fn target_follows_the_bulk_flows() {
        // Two packets per flow is the least TCP keeps in flight: 16 flows
        // then wait 22 ms (32 at the start), which is not a queue CoDel can shorten.
        let (drops, wait) = standing(16, 2, true);
        assert!(drops == 0 && wait < 40, "{drops} drops, {wait} ms");
        // Control: the fixed target drops from them all the time.
        let (drops, _) = standing(16, 2, false);
        assert!(drops > 100, "fixed target: {drops} drops");
        // A real standing queue is still signalled, with few flows as before.
        assert!(standing(16, 8, true).0 > 50);
        assert_eq!(standing(2, 12, true), standing(2, 12, false));
    }

    /// 16 uploads at 18 Mbit/s with a 100 ms limit, 3 packets queued each;
    /// then flow 15 sends 118 packets at once (macOS in loss recovery).
    /// Flow `f` belongs to LAN host `host(f)`. Returns the longest wait in ms.
    fn burst_wait(flow_limit: bool, isolation: Isolation, host: impl Fn(u32) -> u32) -> u64 {
        let t = 681_778; // 1534 bytes at 18 Mbit/s
        let codel = Params {
            max_packets: 2048,
            limit_bytes: 145 * MAX_PACKET,
            ecn: false,
            ..Params::default()
        };
        let mut q = Cake::new(CakeParams { flow_limit, packet_time_ns: t, codel, isolation, ..CakeParams::default() });
        let mk = |f| host_pkt(f, host(f), 100 + f, 0);
        for _ in 0..3 {
            for f in 0..16 {
                q.enqueue(mk(f), 0).unwrap();
            }
        }
        let mut max = 0;
        for i in 1..2000u64 {
            let p = take(&mut q, i * t).unwrap();
            let _ = q.enqueue(mk(p.flow), i * t);
            if i == 200 {
                q.take_max_sojourn_ns();
                for _ in 0..118 {
                    let _ = q.enqueue(mk(15), i * t);
                }
            }
            max = max.max(if i > 200 { q.take_max_sojourn_ns() } else { 0 });
        }
        assert_eq!(q.flow_limit_drops > 0, flow_limit);
        max / MS
    }

    #[test]
    fn a_burst_waits_no_longer_than_the_limit() {
        // One host; four hosts of 4; the burst from the host with 15 of the
        // 16 flows (it gets half the rate), and from the one with 1.
        let hosts: [fn(u32) -> u32; 4] = [|_| 1, |f| f % 4, |f| u32::from(f > 0), |f| u32::from(f == 15)];
        for (i, host) in hosts.into_iter().enumerate() {
            let w = burst_wait(true, Isolation::Triple, host);
            assert!(w <= 125, "hosts {i}: {w} ms");
        }
        assert!(burst_wait(true, Isolation::Flows, |_| 1) <= 125);
        // Control: without the limit the burst waits for its 1/16 share.
        let w = burst_wait(false, Isolation::Triple, |_| 1);
        assert!(w > 400, "without the limit {w} ms");
    }

    #[test]
    fn the_flow_limit_leaves_room_to_start() {
        let codel = Params { max_packets: 2048, limit_bytes: 145 * MAX_PACKET, ..Params::default() };
        let mut q = Cake::new(CakeParams { flow_limit: true, codel, ..CakeParams::default() });
        // A single flow may use the whole limit.
        for i in 0..140 {
            q.enqueue(host_pkt(0, 1, 100, i), 0).unwrap();
        }
        assert_eq!(q.flow_limit_drops, 0);
        while take(&mut q, 0).is_some() {}
        // 30 busy flows: a new one still gets its first window in.
        for i in 0..4 {
            for f in 0..30 {
                q.enqueue(host_pkt(f, 1, 100 + f, i), 0).unwrap();
            }
        }
        for _ in 0..60 {
            take(&mut q, 0).unwrap();
        }
        for i in 0..10 {
            q.enqueue(host_pkt(99, 1, 999, i), 0).unwrap();
        }
        assert_eq!(q.flow_limit_drops, 0);
        // The next one is refused itself, not the oldest dropped.
        assert_eq!(q.enqueue(host_pkt(99, 1, 999, 10), 0).unwrap_err().seq, 10);
        assert_eq!(q.flow_limit_drops, 1);
    }

    /// Host A runs 1 bulk flow, host B runs 8; all backlogged. Returns
    /// A's share / B's share of the dequeued bytes. `download`: the hosts
    /// are destinations (LAN egress) instead of sources (WAN egress).
    fn host_share(isolation: Isolation, download: bool) -> f64 {
        let mut q = cake(isolation, big());
        let (a, b) = (1, 2);
        for seq in 0..300 {
            // Each flow talks to its own remote server, as on the internet.
            let mk = |flow, host| {
                let remote = 100 + flow;
                if download {
                    host_pkt(flow, remote, host, seq)
                } else {
                    host_pkt(flow, host, remote, seq)
                }
            };
            // A gets enough backlog to stay busy for the whole measurement.
            for _ in 0..4 {
                q.enqueue(mk(0, a), 0).unwrap();
            }
            for f in 1..=8 {
                q.enqueue(mk(f, b), 0).unwrap();
            }
        }
        let mut bytes = [0u64; 2];
        for _ in 0..1800 {
            let p = take(&mut q, 0).unwrap();
            bytes[(p.flow != 0) as usize] += p.len as u64;
        }
        bytes[0] as f64 / bytes[1] as f64
    }

    #[test]
    fn host_isolation_shares_per_host_not_per_flow() {
        for (iso, download) in [
            (Isolation::Triple, false),
            (Isolation::Triple, true),
            (Isolation::DualSrcHost, false),
            (Isolation::DualDstHost, true),
        ] {
            let r = host_share(iso, download);
            assert!(
                (0.8..1.25).contains(&r),
                "{iso:?} download={download}: A/B {r:.2}"
            );
        }
        // Controls: flow fairness only, or isolating the wrong side,
        // gives the 8-flow host 8 shares.
        for (iso, download) in [
            (Isolation::Flows, false),
            (Isolation::DualDstHost, false),
            (Isolation::DualSrcHost, true),
        ] {
            let r = host_share(iso, download);
            assert!(
                (0.1..0.15).contains(&r),
                "{iso:?} download={download}: A/B {r:.2}"
            );
        }
    }

    #[test]
    fn host_counts_return_to_zero() {
        let mut q = cake(Isolation::Triple, big());
        for seq in 0..50 {
            for f in 0..20 {
                q.enqueue(host_pkt(f, f % 3, 7, seq), 0).unwrap();
            }
        }
        assert_eq!(q.active_hosts(), (3, 1));
        while take(&mut q, 0).is_some() {}
        assert_eq!(q.active_hosts(), (0, 0));
        assert!(
            q.src_hosts
                .iter()
                .chain(&q.dst_hosts)
                .all(|h| h.bulk == 0 && h.refs == 0)
        );
        assert_eq!((q.bulk_flows, q.bulk_hosts), (0, [0, 0]));
        assert_eq!(q.active_flows(), (0, 0));
    }

    #[test]
    fn set_associative_hashing_avoids_collisions() {
        let mut q = cake(Isolation::Flows, big());
        let sets = q.flows.len() / q.p.ways;
        let bucket = |f: u32| spread(pkt(f, 64, 0).flow_hash()) as usize % sets;
        // Nine flows that all hash into the same 8-way set.
        let same: Vec<u32> = (0..).filter(|&f| bucket(f) == bucket(0)).take(9).collect();
        for &f in &same[..8] {
            q.enqueue(pkt(f, 64, 0), 0).unwrap();
        }
        assert_eq!((q.active_flows().0, q.way_collisions), (8, 0));
        q.enqueue(pkt(same[8], 64, 0), 0).unwrap();
        assert_eq!(
            (q.active_flows().0, q.way_collisions),
            (8, 1),
            "the 9th shares"
        );
        // Each of the first eight is still served in order, ahead of nothing.
        while take(&mut q, 0).is_some() {}
        // Once drained, the set is free again.
        q.enqueue(pkt(same[8], 64, 1), 0).unwrap();
        assert_eq!(q.way_collisions, 1);
    }

    #[test]
    fn a_flow_stays_in_order() {
        let mut q = cake(Isolation::Triple, big());
        for i in 0..300 {
            q.enqueue(host_pkt(i as u32 % 7, i as u32 % 3, 1, i), 0)
                .unwrap();
        }
        let mut last = [None::<u64>; 7];
        while let Some(p) = take(&mut q, 0) {
            let l = &mut last[p.flow as usize];
            assert!(l.is_none_or(|l| l < p.seq), "flow {} reordered", p.flow);
            *l = Some(p.seq);
        }
    }

    fn params(ecn: bool) -> Params {
        crate::testutil::params(ecn)
    }

    /// The real-line upload case: a sender that ignores ECN marks (or whose
    /// marks are bleached on the path), at 125 % of the link, plus a ping.
    /// FQ-CoDel only marks it, so its own queue sits at the hard limit.
    /// COBALT's BLUE drops anyway and keeps that queue short.
    #[test]
    fn blue_contains_a_flow_that_ignores_ecn() {
        let mk = || {
            [
                Sender::Fixed { pkts_per_ms: 5.0 },
                Sender::Sparse { every_ms: 20.0 },
            ]
        };
        let mut fq = FqCodel::new(FqParams {
            codel: params(true),
            ..FqParams::default()
        });
        let f = simulate(&mut fq, &mut mk(), true);
        let mut ck = cake(Isolation::Triple, params(true));
        let c = simulate(&mut ck, &mut mk(), true);
        std::eprintln!(
            "ECN-ignoring flood: fq_codel flood sojourn p50 {:.1} ms, overflow drops {} | cake p50 {:.1} ms, overflow {}, blue drops {}, ping p99 {:.2} ms",
            pct(&f.sojourn[0], 50) as f64 / 1e6,
            fq.overflow_drops,
            pct(&c.sojourn[0], 50) as f64 / 1e6,
            ck.overflow_drops,
            ck.blue_drops,
            pct(&c.sparse_sojourn, 99) as f64 / 1e6,
        );
        assert!(
            pct(&f.sojourn[0], 50) > 50 * MS,
            "control: fq_codel queue at the limit"
        );
        assert!(ck.blue_drops > 0);
        assert!(
            pct(&c.sojourn[0], 50) < pct(&f.sojourn[0], 50) / 2,
            "BLUE should at least halve the flood's own queue"
        );
        assert!(pct(&c.sparse_sojourn, 99) < MS);
        assert!(c.utilisation > 0.95, "util {:.3}", c.utilisation);
    }

    /// Responsive flows never overflow, so BLUE stays out of the way, and
    /// CAKE keeps FQ-CoDel's results (ping, fairness, utilisation).
    #[test]
    fn responsive_flows_are_left_to_codel() {
        for ecn in [false, true] {
            let mut senders: Vec<Sender> = [10.0, 20.0, 40.0, 80.0]
                .map(|rtt_ms| Sender::Reno {
                    rtt_ms,
                    cwnd: 4.0,
                    last_signal: 0,
                })
                .into_iter()
                .chain([Sender::Sparse { every_ms: 20.0 }])
                .collect();
            let mut q = cake(Isolation::Triple, params(ecn));
            let r = simulate(&mut q, &mut senders, ecn);
            let d = &r.delivered[..4];
            let s: f64 = d.iter().map(|&x| x as f64).sum();
            let s2: f64 = d.iter().map(|&x| (x as f64).powi(2)).sum();
            let jain = s * s / (4.0 * s2);
            std::eprintln!(
                "cake 4 reno + ping (ecn {ecn}): util {:.3}, fairness {jain:.3}, ping p99 {:.2} ms, blue drops {}",
                r.utilisation,
                pct(&r.sparse_sojourn, 99) as f64 / 1e6,
                q.blue_drops
            );
            assert_eq!(q.blue_drops, 0);
            assert!(r.utilisation > 0.95 && jain > 0.95);
            assert!(pct(&r.sparse_sojourn, 99) < 2 * MS);
        }
    }

    /// Two LAN hosts upload: A with 1 Reno flow, B with 4. Per-host
    /// fairness gives A about half the link (FQ-CoDel: a fifth).
    #[test]
    fn host_fairness_with_tcp_like_flows() {
        let mk = || {
            vec![
                Sender::Reno {
                    rtt_ms: 20.0,
                    cwnd: 4.0,
                    last_signal: 0,
                };
                5
            ]
        };
        let hosts = [1, 2, 2, 2, 2];
        let mut q = cake(Isolation::Triple, params(false));
        let c = simulate_hosts(&mut q, &mut mk(), &hosts, false);
        let mut fq = FqCodel::new(FqParams {
            codel: params(false),
            ..FqParams::default()
        });
        let f = simulate_hosts(&mut fq, &mut mk(), &hosts, false);
        let share = |r: &crate::testutil::Result| {
            r.delivered[0] as f64 / r.delivered.iter().sum::<u64>() as f64
        };
        std::eprintln!(
            "host A (1 flow) vs B (4 flows): cake A share {:.2} (util {:.3}) | fq_codel A share {:.2}",
            share(&c),
            c.utilisation,
            share(&f)
        );
        // A's single Reno flow can't always fill its half (sawtooth); B
        // takes the slack, so A ends a little under 0.5.
        assert!(
            (0.38..0.6).contains(&share(&c)),
            "cake A share {:.2}",
            share(&c)
        );
        assert!(
            share(&f) < 0.25,
            "control: fq_codel A share {:.2}",
            share(&f)
        );
        assert!(c.utilisation > 0.9);
    }

    /// TCP-like senders starting together in slow start (initial window
    /// 10, +1 per ACK, then +1/cwnd; a loss halves the window once per
    /// RTT, noticed one RTT plus the queue's delay after the drop) through
    /// `q`, drained at `link` packets per ms. Returns (largest sojourn,
    /// utilisation after the first second, overflow drops).
    fn slow_start(q: &mut Cake<Pkt>, flows: usize, link: f64, rtt_ms: u64) -> (u64, f64, u64) {
        use std::collections::VecDeque;
        struct Tcp {
            cwnd: f64,
            ssthresh: f64,
            inflight: u64,
            acks: VecDeque<u64>,
            losses: VecDeque<u64>,
            seen_drops: u64,
            last_cut: u64,
        }
        reset_drops();
        let rtt = rtt_ms * MS;
        let mut tcp: Vec<Tcp> = (0..flows)
            .map(|_| Tcp {
                cwnd: 10.0,
                ssthresh: f64::INFINITY,
                inflight: 0,
                acks: VecDeque::new(),
                losses: VecDeque::new(),
                seen_drops: 0,
                last_cut: 0,
            })
            .collect();
        let total = 40_000u64; // 4 s at 0.1 ms
        let (mut credit, mut seq, mut max_soj, mut sent_after, mut slots) = (0.0, 0, 0, 0u64, 0.0);
        for t in 0..total {
            let now = t * MS / 10;
            let delay = (q.stats().backlog_bytes as f64 / 1514.0 / link * MS as f64) as u64;
            for (f, s) in tcp.iter_mut().enumerate() {
                while s.acks.front().is_some_and(|&a| a <= now) {
                    s.acks.pop_front();
                    s.inflight -= 1;
                    s.cwnd += if s.cwnd < s.ssthresh { 1.0 } else { 1.0 / s.cwnd };
                }
                let d = drops(f);
                for _ in s.seen_drops..d {
                    s.losses.push_back(now + rtt + delay);
                }
                s.seen_drops = d;
                while s.losses.front().is_some_and(|&l| l <= now) {
                    s.losses.pop_front();
                    s.inflight -= 1;
                    if now - s.last_cut > rtt + delay {
                        s.ssthresh = (s.cwnd / 2.0).max(2.0);
                        s.cwnd = s.ssthresh;
                        s.last_cut = now;
                    }
                }
                while (s.inflight as f64) < s.cwnd {
                    seq += 1;
                    let mut p = host_pkt(f as u32, 1, 100 + f as u32, seq);
                    p.len = 1514;
                    p.sent = now;
                    let _ = q.enqueue(p, now);
                    s.inflight += 1;
                }
            }
            credit += link / 10.0;
            if t >= total / 4 {
                slots += link / 10.0;
            }
            while credit >= 1.0 {
                let Some(p) = take(q, now) else {
                    credit = 0.0;
                    break;
                };
                credit -= 1.0;
                max_soj = max_soj.max(now - p.sent);
                if t >= total / 4 {
                    sent_after += 1;
                }
                tcp[p.flow as usize].acks.push_back(now + rtt);
            }
        }
        (max_soj, sent_after as f64 / slots, q.overflow_drops)
    }

    /// The fixed limit (384 full packets, ~260 ms at 18 Mbit/s) lets slow
    /// start build a queue far past CoDel's target before CoDel's first
    /// drops take effect (the upload spike measured on the apu4); a limit
    /// set from the rate (100 ms) caps it without costing throughput, as
    /// long as BLUE leaves the overflowing slow-start flow alone (control:
    /// `blue_after = 0`, every overflow counts, and throughput collapses).
    #[test]
    fn rate_based_limit_caps_the_slow_start_spike() {
        let link = 18_000_000.0 / (1514.0 * 8.0) / 1000.0; // 18 Mbit/s in packets/ms
        let rate = crate::shaper::Rate::kbit(18_000);
        let fixed = 384 * 1514;
        let budget = rate.queue_limit_bytes(100 * MS, 16 * 1514, fixed);
        for (flows, rtt_ms) in [(1, 20), (4, 20), (1, 80), (4, 80)] {
            let run = |limit_bytes, blue_after| {
                let mut q = Cake::new(CakeParams {
                    codel: Params {
                        limit_bytes,
                        ..params(false)
                    },
                    blue_after,
                    ..CakeParams::default()
                });
                let (soj, util, ovf) = slow_start(&mut q, flows, link, rtt_ms);
                (soj, util, ovf, q.blue_drops)
            };
            let (old_soj, old_util, old_ovf, _) = run(fixed, 2);
            let (new_soj, new_util, new_ovf, new_blue) = run(budget, 2);
            let (_, ctl_util, _, ctl_blue) = run(budget, 0);
            std::eprintln!(
                "slow start, {flows} flow(s), RTT {rtt_ms} ms, 18 Mbit/s: fixed limit peak {} ms (util {old_util:.3}, {old_ovf} overflow) | \
                 100 ms limit ({} pkts) peak {} ms (util {new_util:.3}, {new_ovf} overflow, {new_blue} blue) | \
                 control blue_after 0: util {ctl_util:.3}, {ctl_blue} blue",
                old_soj / MS,
                budget / 1514,
                new_soj / MS,
            );
            let what = std::format!("{flows} flow(s), RTT {rtt_ms} ms");
            assert!(new_soj <= 101 * MS, "{what}: peak {} ms", new_soj / MS);
            assert!(old_soj > 150 * MS, "control, {what}: fixed limit peak only {} ms", old_soj / MS);
            assert!(
                new_util > 0.8 && new_util > old_util - 0.03,
                "{what}: util {new_util:.3} vs {old_util:.3}"
            );
            assert_eq!(new_blue, 0, "{what}");
            if flows == 1 {
                assert!(ctl_util < new_util - 0.2, "control, {what}: util {ctl_util:.3}");
            }
        }
    }

    fn filtering(on: bool) -> Cake<Pkt> {
        Cake::new(CakeParams {
            codel: big(),
            ack_filter: on,
            ..CakeParams::default()
        })
    }

    /// Ten ACKs of one connection queued back to back: the filter keeps
    /// the newest two (one older ACK stays next to the new one), in order;
    /// without it all ten wait.
    #[test]
    fn ack_filter_keeps_the_two_newest_acks() {
        for on in [true, false] {
            reset_drops();
            let mut q = filtering(on);
            for k in 1..=10u32 {
                q.enqueue(ack_pkt(1, 5000, k * 1000, k as u64), 0).unwrap();
            }
            let s = q.stats();
            let acks: Vec<u32> = core::iter::from_fn(|| take(&mut q, 0))
                .map(|p| u32::from_be_bytes(p.ack.as_ref().unwrap()[28..32].try_into().unwrap()))
                .collect();
            if on {
                assert_eq!((s.backlog_packets, q.ack_drops, s.dropped), (2, 8, 8));
                assert_eq!(acks, [9000, 10_000]);
            } else {
                assert_eq!((s.backlog_packets, q.ack_drops), (10, 0));
                assert_eq!(acks.len(), 10);
            }
            assert_eq!(s.aqm_actions, 0, "filtered ACKs are not AQM actions");
        }
    }

    /// Only redundant ACKs of the same connection go: duplicate ACKs (the
    /// sender's loss signal), other connections sharing the queue and
    /// data packets stay.
    #[test]
    fn ack_filter_keeps_dupacks_other_connections_and_data() {
        reset_drops();
        let mut q = filtering(true);
        for k in 0..6 {
            q.enqueue(ack_pkt(1, 5000, 1000, k), 0).unwrap();
        }
        assert_eq!(q.ack_drops, 0, "duplicate ACKs");
        reset_drops();
        let mut q = filtering(true);
        let mut seq = 0;
        for k in 1..=5u32 {
            seq += 1;
            // Same flow queue (a hash collision), another connection.
            q.enqueue(ack_pkt(1, 6000, k * 1000, seq), 0).unwrap();
            seq += 1;
            q.enqueue(pkt(1, 1500, seq), 0).unwrap();
        }
        assert_eq!(q.ack_drops, 3, "connection 6000 thinned to two ACKs");
        q.enqueue(ack_pkt(1, 5000, 99_000, 99), 0).unwrap();
        assert_eq!(q.ack_drops, 3, "connection 5000 has no older ACK queued");
        assert_eq!(q.stats().backlog_packets, 2 + 5 + 1, "data packets stay");
    }

    /// An asymmetric upload (3 Mbit/s) carries a bulk upload and the ACKs
    /// of a fast download (4 ACKs/ms, more than the ACK flow's fair share,
    /// so they queue). The filter keeps the ACK queue at two packets, so
    /// the newest acknowledgement leaves sooner, and the bytes it saves go
    /// to the upload; the last ACK still gets through.
    #[test]
    fn ack_filter_on_an_asymmetric_upload() {
        let run = |on: bool| {
            reset_drops();
            let mut q = Cake::new(CakeParams {
                codel: params(false),
                ack_filter: on,
                ..CakeParams::default()
            });
            let (mut credit, mut seq, mut ack_no) = (0.0f64, 0u64, 0u32);
            let (mut bulk_out, mut bulk_in) = (0u64, 0u64);
            let mut ack_soj = Vec::new();
            let mut last_ack = 0u32;
            for t in 0..100_000u64 {
                let now = t * MS / 10;
                // The download's ACKs: 4 per ms.
                if t % 10 < 4 {
                    seq += 1;
                    ack_no = ack_no.wrapping_add(2896);
                    let mut p = ack_pkt(2, 5000, ack_no, seq);
                    p.sent = now;
                    let _ = q.enqueue(p, now);
                }
                // A greedy upload: keeps up to 40 packets queued (at most
                // 4 new ones per step, so a full queue can't spin here).
                for _ in 0..4 {
                    if bulk_in.saturating_sub(bulk_out + drops(1)) >= 40 {
                        break;
                    }
                    seq += 1;
                    bulk_in += 1;
                    let mut p = pkt(1, 1500, seq);
                    p.sent = now;
                    let _ = q.enqueue(p, now);
                }
                credit += 375.0 / 10.0; // 3 Mbit/s in bytes per 0.1 ms
                while credit > 0.0 {
                    let Some(p) = take(&mut q, now) else {
                        credit = 0.0;
                        break;
                    };
                    credit -= p.len as f64;
                    if p.flow == 1 {
                        bulk_out += 1;
                    } else {
                        ack_soj.push(now - p.sent);
                        last_ack = u32::from_be_bytes(p.ack.as_ref().unwrap()[28..32].try_into().unwrap());
                    }
                }
            }
            ack_soj.sort_unstable();
            (pct(&ack_soj, 50), bulk_out, last_ack, ack_no, q.ack_drops, drops(2))
        };
        let (soj_on, bulk_on, last_on, sent_on, filtered, _) = run(true);
        let (soj_off, bulk_off, _, _, _, aqm_off) = run(false);
        std::eprintln!(
            "asymmetric upload: ACK sojourn p50 {:.2} ms with the filter ({filtered} filtered) vs {:.2} ms without ({aqm_off} ACKs dropped by CoDel/overflow); upload {bulk_on} vs {bulk_off} packets",
            soj_on as f64 / 1e6,
            soj_off as f64 / 1e6,
        );
        assert!(filtered > 10_000, "filter active: {filtered}");
        assert!(soj_on * 2 < soj_off, "ACK sojourn {soj_on} vs {soj_off}");
        assert!(bulk_on > bulk_off * 11 / 10, "upload {bulk_on} vs {bulk_off}");
        // The newest acknowledgement is never lost: the last one sent
        // within the final few milliseconds got through.
        assert!(sent_on.wrapping_sub(last_on) <= 2896 * 40, "last ACK {last_on} of {sent_on}");
    }
}
