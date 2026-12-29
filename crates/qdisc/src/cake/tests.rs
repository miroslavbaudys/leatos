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
fn target_follows_the_heavy_flows() {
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
            .all(|h| h.bulk == 0 && h.heavy == 0 && h.refs == 0)
    );
    assert_eq!((q.heavy_flows, q.heavy_hosts), (0, [0, 0]));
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

// ---- review of 2026-12-29 -----------------------------------------------------

/// A flow's hash as `Pkt` makes it.
fn hash_of(flow: u32) -> u32 {
    core::mem::ManuallyDrop::new(pkt(flow, 1, 0)).flow_hash()
}

/// The queue of a flow.
fn flow_of(q: &Cake<Pkt>, flow: u32) -> usize {
    q.flows.iter().position(|f| f.tag == hash_of(flow)).unwrap()
}

/// BLUE's penalty wears off with time, also while the flow sends nothing.
#[test]
fn blue_forgets_an_idle_flow() {
    let mut q = cake(Isolation::Flows, big());
    q.enqueue(pkt(1, 1500, 0), 0).unwrap();
    take(&mut q, 0).unwrap();
    assert!(take(&mut q, 0).is_none());
    let fi = flow_of(&q, 1);
    let set = |q: &mut Cake<Pkt>, p: f64| q.flows[fi].blue = Blue { p_drop: (p * 4294967296.0) as u32, timer: 0 };
    // Ten minutes later, twenty packets, one a second: none is dropped.
    set(&mut q, 0.99);
    for s in 600..620 {
        let now = s * 1000 * MS;
        q.enqueue(pkt(1, 1500, s), now).unwrap();
        assert!(take(&mut q, now).is_some(), "dropped after {s} s of quiet");
        assert!(take(&mut q, now).is_none());
    }
    // Control: right after the overflow the penalty is still there.
    set(&mut q, 0.5);
    q.flows[fi].blue.timer = 620_000 * MS;
    q.enqueue(pkt(1, 1500, 0), 620_020 * MS).unwrap();
    let p = q.flows[fi].blue.p_drop;
    assert!(p > (0.49 * 4294967296.0) as u32, "forgotten at once: {p:#x}");
}

/// BLUE never drops the only packet a flow has queued: nothing behind it
/// would tell the sender.
#[test]
fn blue_keeps_the_last_packet() {
    let mut q = cake(Isolation::Flows, big());
    let sure = |q: &mut Cake<Pkt>, now| {
        let fi = flow_of(q, 1);
        q.flows[fi].blue = Blue { p_drop: u32::MAX, timer: now };
    };
    for s in 0..50 {
        q.enqueue(pkt(1, 1500, s), s * MS).unwrap();
        sure(&mut q, s * MS);
        assert!(take(&mut q, s * MS).is_some(), "packet {s} was alone and dropped");
        assert!(take(&mut q, s * MS).is_none());
    }
    // Control: of ten queued ones only the last is left.
    for s in 0..10 {
        q.enqueue(pkt(1, 1500, s), 60 * MS).unwrap();
    }
    sure(&mut q, 60 * MS);
    assert_eq!(take(&mut q, 60 * MS).unwrap().seq, 9);
}

/// CoDel's first signal took a flow's last packet, while others had some
/// queued; what it sends seconds later has not ignored that signal.
#[test]
fn a_signal_that_empties_the_queue_is_over() {
    let mut one = Lone { left: 1, at: 0 };
    let p = Params::default();
    let (mut st, mut soj) = (Stats::default(), Sojourn::default());
    let mut vars = Vars::default();
    // Above target for more than an interval, always with others queued.
    for t in 0..=10 {
        one.left = 1;
        let _ = vars.dequeue(&mut one, &p, &mut st, &mut soj, (100 + t * 10) * MS).map(|mut p| p.delivered = true);
    }
    assert_eq!(st.dropped, 1, "the last one was the signal");
    assert_eq!(vars.signalling_for(5000 * MS), None, "the queue is empty: nothing is being signalled");
}

/// A CoDel source with one packet of ours, others' behind it.
struct Lone {
    left: usize,
    at: u64,
}
impl crate::codel::Source<Pkt> for Lone {
    fn pop(&mut self) -> Option<(Pkt, u64)> {
        self.left = self.left.checked_sub(1)?;
        Some((pkt(1, 1500, 0), self.at))
    }
    fn backlog_bytes(&self) -> usize {
        1 << 20
    }
}

/// A smaller limit cuts the backlog, also of a flow at its own limit.
#[test]
fn a_smaller_limit_trims_at_once() {
    let mut q = Cake::new(CakeParams { codel: big(), flow_limit: true, ..CakeParams::default() });
    for s in 0..340 {
        q.enqueue(pkt(1, 1500, s), 0).unwrap();
    }
    q.set_limit_bytes(25_000);
    let _ = q.enqueue(pkt(1, 1500, 340), MS);
    let s = q.stats();
    assert!(s.backlog_bytes <= 25_000, "{} bytes queued", s.backlog_bytes);
    assert!(s.backlog_bytes > 20_000, "too much: {} bytes left", s.backlog_bytes);
    assert_eq!(s.dropped + s.backlog_packets as u64, 341);
}

/// Seventeen flows of one set: eight queues, all taken, then one free.
#[test]
fn a_flow_that_shared_a_queue_stays_in_order() {
    let mut q = Cake::new(CakeParams { codel: big(), flows: 8, isolation: Isolation::Flows, ..CakeParams::default() });
    // Flows 1-8 take the queues; 9 must share one.
    for f in 1..=8 {
        let n = if f == 1 { 1 } else { 30 };
        for s in 0..n {
            q.enqueue(pkt(f, 1500, s), 0).unwrap();
        }
    }
    let x = (9..100).find(|&f| {
        let h = spread(hash_of(f)) as usize;
        q.flows[h % 8].tag != hash_of(1)
    });
    let x = x.unwrap();
    for s in 0..10 {
        q.enqueue(pkt(x, 1500, s), 0).unwrap();
    }
    assert!(q.way_collisions > 0);
    // Flow 1's queue drains and is free; x sends on.
    let (mut last, mut sent, mut seen) = (None, 10, 0);
    for i in 0..400 {
        let Some(p) = take(&mut q, i) else { break };
        if p.flow == x {
            assert!(last < Some(p.seq), "packet {} after {last:?}", p.seq);
            last = Some(p.seq);
            seen += 1;
        }
        if i % 4 == 0 && sent < 60 {
            q.enqueue(pkt(x, 1500, sent), i).unwrap();
            sent += 1;
        }
    }
    assert_eq!(seen, sent, "all of them came out");
    // Nothing of x is left in the shared queue: now it gets its own.
    q.enqueue(pkt(x, 1500, 100), 500).unwrap();
    assert!(q.flows.iter().any(|f| f.tag == hash_of(x) && f.list != List::None));
}

/// Hundreds of uploads of one host: a dequeue's work stays bounded.
#[test]
fn many_flows_of_one_host_do_not_stall_a_dequeue() {
    const N: u32 = 300;
    let mut q = cake(Isolation::DualSrcHost, big());
    for s in 0..4 {
        for f in 0..N {
            q.enqueue(host_pkt(f, 1, f, s), 0).unwrap();
        }
    }
    let (mut worst, mut per_flow) = (0, vec![0; N as usize]);
    for i in 0..3000u64 {
        let before = q.rotations;
        let p = take(&mut q, i).unwrap();
        worst = worst.max(q.rotations - before);
        per_flow[p.flow as usize] += 1;
        q.enqueue(host_pkt(p.flow, 1, p.flow, i), i).unwrap();
    }
    assert!(per_flow.iter().all(|&n| (9..=11).contains(&n)), "unfair: {per_flow:?}");
    assert!(worst <= 4 * u64::from(N), "{worst} turns for one packet");
}

/// The packet limit is hit by a flood of small packets: it pays, not the
/// upload with fewer but larger ones.
#[test]
fn a_flood_that_fills_the_slots_pays() {
    fn left(q: &mut impl Qdisc<Pkt>) -> (usize, usize) {
        reset_drops();
        for s in 0..44 {
            assert!(q.enqueue(pkt(1, 1514, s), 0).is_ok());
        }
        for s in 0..2000 {
            let _ = q.enqueue(pkt(2, 64, s), 0);
        }
        (44 - drops(1) as usize, q.stats().backlog_packets)
    }
    let codel = params(false);
    assert_eq!(left(&mut cake(Isolation::Triple, codel)), (44, 384), "CAKE");
    let mut fq = FqCodel::new(FqParams { codel, ..FqParams::default() });
    assert_eq!(left(&mut fq), (44, 384), "FQ-CoDel");
}

/// A light flow in debt for its one packet has nothing queued: it does not
/// count among the bulk flows, whose share and target depend on it.
#[test]
fn light_flows_do_not_count_as_bulk() {
    let mut q = cake(Isolation::DualSrcHost, big());
    let (mut most, mut sum, mut n, mut in_debt) = (0, 0, 0u32, 0);
    for s in 0..20 {
        for f in 0..8 {
            q.enqueue(host_pkt(f, 1, f, s), 0).unwrap();
        }
    }
    for i in 0..4000u64 {
        // Every fourth packet a light flow's, 40 of them in turn.
        if i % 4 == 0 {
            let f = 100 + (i / 4 % 40) as u32;
            let mut p = host_pkt(f, 1, f, i);
            p.len = 300;
            q.enqueue(p, i).unwrap();
        }
        let p = take(&mut q, i).unwrap();
        if p.flow < 8 {
            q.enqueue(host_pkt(p.flow, 1, p.flow, i), i).unwrap();
        }
        if i > 500 {
            in_debt += u32::from(q.src_hosts.iter().any(|h| h.bulk > h.heavy));
            (most, sum, n) = (most.max(q.heavy_flows), sum + q.heavy_flows, n + 1);
        }
    }
    assert!(in_debt > 500, "light flows were in debt only {in_debt} times");
    assert!(most <= 8, "at most {most}, on average {} bulk flows of 8", f64::from(sum) / f64::from(n));
}

/// Skipping rounds in which nobody may send changes nothing but the time:
/// the same packets in the same order as going round singly.
#[test]
fn skipped_rounds_equal_single_ones() {
    for hosts in [1, 3, 40] {
        let run = |single: bool| {
            let mut q = cake(Isolation::Triple, big());
            q.single_rounds = single;
            let mut seed = 7u64;
            let mut next = |n: u64| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (seed >> 33) % n
            };
            let mut out = Vec::new();
            for i in 0..6000 {
                for _ in 0..next(3) + u64::from(i < 400) {
                    let f = next(120) as u32;
                    let mut p = host_pkt(f, f % hosts, 1000 + f, i);
                    p.len = 60 + next(1455) as usize;
                    q.enqueue(p, i * 1000).unwrap();
                }
                out.extend(take(&mut q, i * 1000).map(|p| (p.flow, p.seq, p.len)));
            }
            (out, q.rotations)
        };
        let ((a, fast), (b, slow)) = (run(false), run(true));
        assert!(a == b, "{hosts} hosts: another order");
        assert!(fast <= slow && (hosts != 1 || fast < slow), "{fast} turns, singly {slow}");
    }
}
