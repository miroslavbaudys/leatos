extern crate std;
use super::*;
use crate::codel::{Codel, Params};
use crate::fifo::BFifo;

const MS: u64 = 1_000_000;

#[derive(Debug, PartialEq)]
struct P(usize);
impl Packet for P {
    fn len_bytes(&self) -> usize {
        self.0
    }
}

/// Drive a shaped qdisc like the datapath does: dequeue until it says
/// Empty/WaitUntil, then jump to the wake-up time (plus `lateness`).
/// Returns (bytes released, time of last release).
fn drain<Q: Qdisc<P>>(q: &mut Q, until: u64, lateness: u64) -> (u64, u64, u64) {
    let (mut now, mut bytes, mut last, mut max_burst) = (0u64, 0u64, 0u64, 0u64);
    while now < until {
        let mut burst = 0;
        loop {
            match q.dequeue(now) {
                Dequeue::Packet(p) => {
                    bytes += p.0 as u64;
                    burst += p.0 as u64;
                    last = now;
                }
                Dequeue::WaitUntil(t) => {
                    now = t.max(now + 1) + lateness;
                    break;
                }
                Dequeue::Empty => return (bytes, last, max_burst.max(burst)),
            }
        }
        max_burst = max_burst.max(burst);
    }
    (bytes, last, max_burst)
}

#[test]
fn tx_time() {
    let r = Rate {
        bits_per_sec: 10_000_000,
        overhead: 38,
        burst_ns: 0,
    };
    assert_eq!(r.tx_time_ns(1500), (1538 * 8 * 100) as u64); // 1538 B at 10 Mbit/s
}

#[test]
fn achieves_the_configured_rate() {
    for kbit in [1_000u64, 10_000, 42_000, 100_000] {
        let mut q = Shaper::new(BFifo::new(100_000, usize::MAX), Some(Rate::kbit(kbit)));
        for _ in 0..20_000 {
            q.enqueue(P(1500), 0).unwrap();
        }
        let secs = 2;
        let (bytes, _, _) = drain(&mut q, secs * 1_000 * MS, 0);
        let mbit = bytes as f64 * 8.0 / secs as f64 / 1e3;
        let err = (mbit - kbit as f64).abs() / kbit as f64;
        assert!(err < 0.01, "{kbit} kbit/s: got {mbit:.0} kbit/s");
    }
}

#[test]
fn late_wakeups_do_not_reduce_the_rate_within_the_window() {
    // Waking 300 µs late every time (< 1 ms window): rate still met.
    let mut q = Shaper::new(BFifo::new(100_000, usize::MAX), Some(Rate::kbit(42_000)));
    for _ in 0..20_000 {
        q.enqueue(P(1500), 0).unwrap();
    }
    let (bytes, _, _) = drain(&mut q, 1_000 * MS, 300_000);
    let kbit = bytes as f64 * 8.0 / 1e3;
    assert!(
        (kbit - 42_000.0).abs() / 42_000.0 < 0.02,
        "{kbit:.0} kbit/s"
    );
}

#[test]
fn bursts_are_bounded_by_the_window_and_idle_earns_no_credit() {
    let rate = Rate::kbit(42_000);
    let mut q = Shaper::new(BFifo::new(100_000, usize::MAX), Some(rate));
    // Send one packet, stay idle for 1 s, then queue a large backlog.
    q.enqueue(P(1500), 0).unwrap();
    assert!(matches!(q.dequeue(0), Dequeue::Packet(_)));
    let t = 1_000 * MS;
    for _ in 0..1000 {
        q.enqueue(P(1500), t).unwrap();
    }
    let mut burst = 0;
    while let Dequeue::Packet(_) = q.dequeue(t) {
        burst += 1500;
    }
    // At most one window (1 ms ≈ 5.25 kB at 42 Mbit/s) + one packet at once.
    let window_bytes = rate.bits_per_sec / 8 / 1000;
    assert!(
        burst as u64 <= window_bytes + 1500,
        "burst {burst} B after idle"
    );
}

#[test]
fn pass_through_without_rate() {
    let mut q = Shaper::new(BFifo::new(10, usize::MAX), None);
    for _ in 0..10 {
        q.enqueue(P(1500), 0).unwrap();
    }
    let mut n = 0;
    while let Dequeue::Packet(_) = q.dequeue(0) {
        n += 1;
    }
    assert_eq!(n, 10);
}

/// Drops one in `every` packets when dequeuing (an AQM in a hurry).
struct DropEvery {
    q: alloc::collections::VecDeque<P>,
    stats: Stats,
    every: u64,
}

impl Qdisc<P> for DropEvery {
    fn enqueue(&mut self, p: P, _now: u64) -> Result<(), P> {
        if self.q.len() >= 4 {
            self.stats.dropped += 1;
            return Err(p);
        }
        self.stats.backlog_bytes += p.0;
        self.q.push_back(p);
        Ok(())
    }
    fn dequeue(&mut self, _now: u64) -> Dequeue<P> {
        loop {
            let Some(p) = self.q.pop_front() else {
                return Dequeue::Empty;
            };
            self.stats.backlog_bytes -= p.0;
            self.stats.dequeued += 1;
            if self.stats.dequeued % self.every == 1 {
                self.stats.dropped += 1;
                continue;
            }
            return Dequeue::Packet(p);
        }
    }
    fn has_room(&self) -> bool {
        self.q.len() < 4
    }
    fn stats(&self) -> Stats {
        Stats {
            backlog_packets: self.q.len(),
            ..self.stats
        }
    }
}

fn drop_every(every: u64) -> DropEvery {
    DropEvery {
        q: alloc::collections::VecDeque::new(),
        stats: Stats::default(),
        every,
    }
}

/// Release times of `n` packets fed one at a time as the shaper allows.
fn release_span(mut q: Shaper<DropEvery>, n: usize) -> (u64, usize) {
    let (mut now, mut out, mut fed) = (0u64, 0usize, 0usize);
    let mut last = 0;
    while fed < n || q.stats().backlog_packets > 0 {
        while fed < n && q.has_room() {
            q.enqueue(P(1500), now).unwrap();
            fed += 1;
        }
        match q.dequeue(now) {
            Dequeue::Packet(_) => {
                out += 1;
                last = now;
            }
            Dequeue::WaitUntil(t) => now = t,
            Dequeue::Empty => now += 1,
        }
    }
    (last, out)
}

#[test]
fn ingress_charges_aqm_drops_to_the_rate() {
    // 1000 packets in, the AQM drops one in 4: egress releases the 750
    // survivors at the full rate, ingress takes as long as for 1000
    // (they all crossed the link already).
    let rate = Rate {
        burst_ns: 0,
        ..Rate::kbit(12_000)
    };
    let per_pkt = rate.tx_time_ns(1500); // 1 ms
    let (egress, out_e) = release_span(Shaper::new(drop_every(4), Some(rate)), 1000);
    let (ingress, out_i) = release_span(Shaper::ingress(drop_every(4), Some(rate)), 1000);
    assert_eq!((out_e, out_i), (750, 750));
    assert!(egress < 750 * per_pkt, "egress {egress} ns");
    assert!(ingress >= 998 * per_pkt, "ingress {ingress} ns for 1000 packets' worth");
    // Half dropped: the charges would hold the 500 to half the rate;
    // the failsafe lets them out at 2/3 (1.5 packet times each).
    let (ingress, out) = release_span(Shaper::ingress(drop_every(2), Some(rate)), 1000);
    assert_eq!(out, 500);
    assert!(
        (745 * per_pkt..=755 * per_pkt).contains(&ingress),
        "ingress {ingress} ns: expected ~750 packet times"
    );
}

#[test]
fn ingress_charges_overflow_drops_and_bypassing_traffic() {
    let rate = Rate {
        burst_ns: 0,
        ..Rate::kbit(12_000)
    };
    let per_pkt = rate.tx_time_ns(1500); // 1 ms
    let mut q = Shaper::ingress(BFifo::new(1, usize::MAX), Some(rate));
    q.enqueue(P(1500), 0).unwrap();
    assert!(matches!(q.dequeue(0), Dequeue::Packet(_)));
    // Next release at 1 ms, the failsafe's at 1.5 ms. Frames that
    // bypassed the queue (for the router) push the release to 3 ms;
    // the failsafe lets the next kept packet out at 1.5 ms.
    q.charge(3000, 2, 0);
    q.enqueue(P(1500), 0).unwrap();
    assert_eq!(q.dequeue(0), Dequeue::WaitUntil(3 * per_pkt / 2));
    assert!(matches!(q.dequeue(3 * per_pkt / 2), Dequeue::Packet(_)));
    // An overflow drop is charged too (release at 4 + 1 ms); the
    // failsafe again comes first, 1.5 ms after the last release.
    q.enqueue(P(1500), 3 * per_pkt / 2).unwrap();
    assert!(q.enqueue(P(1500), 3 * per_pkt / 2).is_err(), "full");
    assert_eq!(q.dequeue(3 * per_pkt / 2), Dequeue::WaitUntil(3 * per_pkt));
    assert_eq!(q.charged_bytes, 4500);
    // Charges reach at most MAX_CHARGE_LEAD_NS ahead (and never pull
    // a release earlier). 300 kbit/s: 40 ms per packet, failsafe 60.
    let slow = Rate {
        burst_ns: 0,
        ..Rate::kbit(300)
    };
    assert_eq!(slow.tx_time_ns(1500), 40 * MS);
    let mut q = Shaper::ingress(BFifo::new(1, usize::MAX), Some(slow));
    q.enqueue(P(1500), 0).unwrap();
    assert!(matches!(q.dequeue(0), Dequeue::Packet(_)));
    q.charge(15_000, 10, 0); // 400 ms of charges
    q.enqueue(P(1500), 0).unwrap();
    assert_eq!(q.dequeue(0), Dequeue::WaitUntil(MAX_CHARGE_LEAD_NS));
    assert!(matches!(q.dequeue(MAX_CHARGE_LEAD_NS), Dequeue::Packet(_)));
    // 100 kbit/s: a packet alone sets the release 120 ms ahead; a
    // charge does not pull it back to the cap.
    let mut q = Shaper::ingress(BFifo::new(1, usize::MAX), Some(Rate { burst_ns: 0, ..Rate::kbit(100) }));
    q.enqueue(P(1500), 0).unwrap();
    assert!(matches!(q.dequeue(0), Dequeue::Packet(_)));
    q.charge(1500, 1, 0);
    q.enqueue(P(1500), 0).unwrap();
    assert_eq!(q.dequeue(0), Dequeue::WaitUntil(120 * MS));
    // Egress mode ignores charges.
    let mut e = Shaper::new(BFifo::new(1, usize::MAX), Some(rate));
    e.charge(3000, 2, 0);
    e.enqueue(P(1500), 0).unwrap();
    assert!(matches!(e.dequeue(0), Dequeue::Packet(_)));
}

/// A packet of flow `flow` from one remote host (7) to a LAN host of its
/// own (100 + flow), stamped with its arrival.
struct F {
    flow: u32,
    at: u64,
}
impl Packet for F {
    fn len_bytes(&self) -> usize {
        1500
    }
    fn flow_hash(&self) -> u32 {
        self.flow.wrapping_mul(0x9e37_79b9)
    }
    fn host_hashes(&self) -> (u32, u32) {
        (7, 100 + self.flow)
    }
}

/// Download through an ingress-shaped CAKE: flow 0 arrives at `load` x
/// the shaped rate and ignores drops; flow 1 is light (1 % of the rate).
/// Polled every 20 µs like the datapath. Returns, over the last 3 of 4
/// seconds: (delivered share of the rate, light flow's share of its
/// load, light flow's largest wait in ms).
fn unresponsive_download(load: f64) -> (f64, f64, f64) {
    download(|_| (0, load), 1_000 * MS, 4_000 * MS, true)
}

/// As [`unresponsive_download`], with the heavy sender a function of
/// time, `(flow, load)` (flow 1 is the light one), and the statistics
/// taken over `warm..end`.
fn download(heavy: impl Fn(u64) -> (u32, f64), warm: u64, end: u64, failsafe: bool) -> (f64, f64, f64) {
    use crate::cake::{Cake, CakeParams};
    let rate = Rate {
        overhead: 32,
        ..Rate::kbit(98_000)
    };
    let mut p = CakeParams::default();
    p.codel.limit_bytes = rate.queue_limit_bytes(100 * MS, 16 * 1514, 1 << 20);
    let mut q = Shaper::ingress(Cake::new(p), Some(rate));
    q.set_failsafe(failsafe);
    let per_pkt = rate.tx_time_ns(1500) as f64;
    let step = 20_000u64;
    let (mut credit, mut sent, mut light_in, mut light_out, mut light_wait) =
        ([0.0f64; 3], 0u64, 0u64, 0u64, 0u64);
    let mut now = 0;
    while now < end {
        for (flow, share) in [heavy(now), (1, 0.01)] {
            credit[flow as usize] += share * step as f64 / per_pkt;
            while credit[flow as usize] >= 1.0 {
                credit[flow as usize] -= 1.0;
                if flow == 1 && now >= warm {
                    light_in += 1;
                }
                let _ = q.enqueue(F { flow, at: now }, now);
            }
        }
        while let Dequeue::Packet(p) = q.dequeue(now) {
            if now >= warm {
                sent += 1;
                if p.flow == 1 && p.at >= warm {
                    light_out += 1;
                    light_wait = light_wait.max(now - p.at);
                }
            }
        }
        now += step;
    }
    let capacity = (end - warm) as f64 / per_pkt;
    (
        sent as f64 / capacity,
        light_out as f64 / light_in as f64,
        light_wait as f64 / 1e6,
    )
}

/// Charging drops must not starve what is kept: a sender that ignores
/// drops and arrives slightly faster than the shaped rate (the line is a
/// little faster than the shaping) used to push the release time ahead
/// without bound, and delivery collapsed (36 % at 1.01x, 0 at 1.05x).
/// As CAKE's failsafe: kept packets still leave at >= 2/3 of the rate.
#[test]
fn ingress_overload_keeps_delivering() {
    for load in [1.01, 1.05, 1.2, 2.0] {
        let (delivered, light, wait) = unresponsive_download(load);
        std::eprintln!(
            "load {load:.2}x: delivered {:.0} % of the rate, light flow {:.0} % (max wait {wait:.1} ms)",
            delivered * 100.0,
            light * 100.0
        );
        assert!(delivered > 0.6, "load {load}: delivered {delivered:.2} of the rate");
        assert!(light > 0.95, "load {load}: light flow got {light:.2} through");
        assert!(wait < 20.0, "load {load}: light flow waited {wait:.1} ms");
    }
    // Control: below the rate nothing is dropped and everything flows.
    let (delivered, light, wait) = unresponsive_download(0.95);
    assert!(delivered > 0.95 && light > 0.99 && wait < 2.0, "{delivered} {light} {wait}");
    // Control: with the failsafe off (the old shaper), delivery collapses.
    let (delivered, _, _) = download(|_| (0, 1.2), 1_000 * MS, 4_000 * MS, false);
    assert!(delivered < 0.1, "failsafe off: delivered {delivered:.2} of the rate");
}

#[test]
fn hold_back_and_failsafe_are_counted() {
    let rate = Rate {
        burst_ns: 0,
        ..Rate::kbit(12_000)
    };
    let per_pkt = rate.tx_time_ns(1500);
    let mut q = Shaper::ingress(BFifo::new(1, usize::MAX), Some(rate));
    q.enqueue(P(1500), 0).unwrap();
    assert!(matches!(q.dequeue(0), Dequeue::Packet(_)));
    q.enqueue(P(1500), 0).unwrap();
    assert_eq!(q.dequeue(0), Dequeue::WaitUntil(per_pkt));
    assert_eq!((q.take_max_held_ns(), q.take_max_held_ns()), (per_pkt, 0));
    assert!(matches!(q.dequeue(per_pkt), Dequeue::Packet(_)));
    assert_eq!(q.failsafe_releases, 0);
    q.charge(3000, 2, per_pkt);
    q.enqueue(P(1500), per_pkt).unwrap();
    assert_eq!(q.dequeue(per_pkt), Dequeue::WaitUntil(5 * per_pkt / 2));
    assert!(matches!(q.dequeue(5 * per_pkt / 2), Dequeue::Packet(_)));
    assert_eq!(q.failsafe_releases, 1);
}

/// A backlog at the rate with nothing charged is the main clock's: the
/// failsafe must not fire (the apu4's soak, 2026-12-06: ~20 % of busy
/// downloads counted as failsafe releases with the 1 ms window, as a
/// failsafe restarted at `now` got the window too and came first), and
/// releases stay within the window, as without the failsafe.
#[test]
fn ingress_backlog_at_the_rate_is_not_failsafe() {
    for kbit in [12_000u64, 98_000] {
        let rate = Rate::kbit(kbit);
        let run = |failsafe: bool| {
            let mut q = Shaper::ingress(BFifo::new(10_000_000, usize::MAX), Some(rate));
            q.set_failsafe(failsafe);
            for _ in 0..5_000 {
                q.enqueue(P(1500), 0).unwrap();
            }
            let until = 5_000 * rate.tx_time_ns(1500) / 2;
            let (bytes, _, max_burst) = drain(&mut q, until, 0);
            (bytes, max_burst, q.failsafe_releases)
        };
        let (bytes, burst, releases) = run(true);
        let (bytes_off, burst_off, _) = run(false);
        assert_eq!(releases, 0, "{kbit} kbit/s: {releases} failsafe releases without a charge");
        let window = rate.bits_per_sec / 8 * rate.burst_ns / 1_000_000_000 + 1500;
        assert!(burst <= window.max(burst_off), "{kbit} kbit/s: burst {burst} B, window {window} B");
        let diff = (bytes as f64 - bytes_off as f64).abs() / bytes_off as f64;
        assert!(diff < 0.01, "{kbit} kbit/s: {bytes} B vs {bytes_off} B without the failsafe");
    }
}

/// After an overload ends, the shaper is back at the full rate within
/// a second: charges for traffic beyond the rate are not a debt that
/// holds the link at 2/3 for as long again. (A new sender: BLUE keeps
/// dropping the one that ignored drops for seconds, as it should.)
#[test]
fn ingress_recovers_after_an_overload() {
    // 5 s of flow 0 at 1.2x, then flow 2 at 0.9x: from 1 s after.
    let heavy = |t| if t < 5_000 * MS { (0, 1.2) } else { (2, 0.9) };
    let (delivered, light, _) = download(heavy, 6_000 * MS, 8_000 * MS, true);
    std::eprintln!("after the overload: delivered {:.0} % of the rate", delivered * 100.0);
    assert!(delivered > 0.88, "delivered {delivered:.2} of the rate (offered 0.90)");
    assert!(light > 0.99);
}

#[test]
fn queue_limit_follows_the_rate() {
    let r = |kbit, overhead| Rate {
        overhead,
        ..Rate::kbit(kbit)
    };
    let (min, max) = (16 * 1514, 384 * 1514);
    // 18 Mbit/s: 673 µs per 1514 B frame, 148 of them in 100 ms.
    assert_eq!(r(18_000, 0).queue_limit_bytes(100 * MS, min, max), 148 * 1514);
    // Overhead makes each frame take longer: fewer fit.
    assert_eq!(r(18_000, 32).queue_limit_bytes(100 * MS, min, max), 145 * 1514);
    // Fast links hit the cap, slow ones the floor.
    assert_eq!(r(90_000, 0).queue_limit_bytes(100 * MS, min, max), max);
    assert_eq!(r(500, 0).queue_limit_bytes(100 * MS, min, max), min);
    // A floor above the cap: the cap wins.
    assert_eq!(r(500, 0).queue_limit_bytes(100 * MS, max + 1, max), max);
}

#[test]
fn empty_queue_reports_empty_not_wait() {
    let mut q = Shaper::new(BFifo::new(10, usize::MAX), Some(Rate::kbit(1_000)));
    q.enqueue(P(1500), 0).unwrap();
    assert!(matches!(q.dequeue(0), Dequeue::Packet(_)));
    assert!(
        matches!(q.dequeue(0), Dequeue::Empty),
        "nothing queued: don't schedule a wake-up"
    );
}

/// The point of the shaper: a TCP-like flow whose real bottleneck is a
/// deep, dumb downstream buffer (the "Wi-Fi"). Unshaped, the queue builds
/// downstream; shaped at 90 % of the bottleneck with CoDel, it stays in
/// our qdisc and short.
#[test]
fn shaping_moves_the_queue_from_a_dumb_downstream_buffer_into_codel() {
    fn run(shape: bool) -> (f64, f64) {
        let bottleneck_pkts_per_ms = 4.0; // ≈ 48 Mbit/s downstream link
        let rtt_ms = 20.0;
        let mut ours = Shaper::new(
            Codel::<P>::new(Params {
                ecn: false,
                ..Params::default()
            }),
            shape.then(|| Rate::kbit(43_000)),
        );
        let mut downstream: alloc::collections::VecDeque<u64> =
            alloc::collections::VecDeque::new(); // enqueue times
        let down_cap = 2000; // deep dumb buffer
        let (mut cwnd, mut acc, mut since_rtt, mut credit) = (10.0f64, 0.0f64, 0.0f64, 0.0f64);
        let mut last_signal = 0u64;
        let mut delays = alloc::vec::Vec::new();
        let mut delivered = 0u64;
        let total = 20_000u64;
        for step in 0..total * 10 {
            let now = step * MS / 10;
            acc += cwnd / rtt_ms / 10.0;
            while acc >= 1.0 {
                acc -= 1.0;
                let _ = ours.enqueue(P(1500), now);
            }
            since_rtt += 0.1;
            if since_rtt >= rtt_ms {
                since_rtt = 0.0;
                cwnd += 1.0;
            }
            let drops_before = ours.stats().dropped;
            // Our egress: hand packets to the downstream buffer as the shaper allows.
            while let Dequeue::Packet(_) = ours.dequeue(now) {
                if downstream.len() < down_cap {
                    downstream.push_back(now);
                }
            }
            let mut dropped = ours.stats().dropped > drops_before;
            if downstream.len() >= down_cap {
                dropped = true;
            }
            // Downstream bottleneck.
            credit += bottleneck_pkts_per_ms / 10.0;
            while credit >= 1.0 {
                let Some(t0) = downstream.pop_front() else {
                    credit = 0.0;
                    break;
                };
                credit -= 1.0;
                if step > total * 5 {
                    delays.push(now - t0);
                    delivered += 1;
                }
            }
            if dropped && now - last_signal > rtt_ms as u64 * MS {
                cwnd = (cwnd / 2.0).max(2.0);
                last_signal = now;
            }
        }
        delays.sort_unstable();
        let med_down_ms = delays[delays.len() / 2] as f64 / 1e6;
        // Measured over the second half: total/2 ms at the bottleneck rate.
        let util = delivered as f64 / (total as f64 / 2.0 * bottleneck_pkts_per_ms);
        (med_down_ms, util)
    }
    let (unshaped_delay, unshaped_util) = run(false);
    let (shaped_delay, shaped_util) = run(true);
    std::eprintln!(
        "downstream queue delay: unshaped {unshaped_delay:.1} ms (util {unshaped_util:.2}), shaped {shaped_delay:.2} ms (util {shaped_util:.2})"
    );
    assert!(
        unshaped_delay > 100.0,
        "unshaped: the dumb buffer should bloat ({unshaped_delay:.1} ms)"
    );
    assert!(
        unshaped_util > 0.95,
        "unshaped utilisation {unshaped_util:.2} (bloat keeps the link busy)"
    );
    assert!(
        shaped_delay < 1.0,
        "shaped: downstream buffer should stay ~empty ({shaped_delay:.2} ms)"
    );
    assert!(
        shaped_util > 0.75,
        "shaped utilisation {shaped_util:.2} (shaped at ~90 % of the bottleneck)"
    );
}

/// One packet that pushes several out: every one of them used the line.
#[test]
fn ingress_charges_every_packet_an_enqueue_drops() {
    use crate::codel::Params;
    let mut codel = Params { max_packets: 1000, limit_bytes: 10_000, ..Params::default() };
    codel.ecn = false;
    let run = |q: &mut dyn FnMut(P) -> (Stats, u64)| {
        for _ in 0..10_000 / 64 {
            q(P(64));
        }
        q(P(1514))
    };
    let rate = Rate::kbit(100_000);
    let mut c = Shaper::ingress(crate::cake::Cake::new(crate::cake::CakeParams { codel, ..Default::default() }), Some(rate));
    let (s, charged) = run(&mut |p| {
        let _ = c.enqueue(p, 0);
        (c.stats(), c.charged_bytes)
    });
    assert!(s.dropped > 20, "{s:?}");
    assert_eq!(charged, s.dropped * 64, "CAKE: {} packets dropped", s.dropped);
    assert_eq!(c.next_tx, rate.tx_time_ns(64) * s.dropped, "the overhead of each");
    let mut f = Shaper::ingress(crate::fq_codel::FqCodel::new(crate::fq_codel::FqParams { codel, ..Default::default() }), Some(rate));
    let (s, charged) = run(&mut |p| {
        let _ = f.enqueue(p, 0);
        (f.stats(), f.charged_bytes)
    });
    assert_eq!(charged, s.dropped * 64, "FQ-CoDel: {} packets dropped", s.dropped);
}
