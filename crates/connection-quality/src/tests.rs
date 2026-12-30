use super::*;
use Reading::{Lost, None as Off, Us};

const MS: u64 = 1_000_000;

/// A monitor on a line whose gateway answers in 4 ms, the internet in 10.
struct Line {
    m: Monitor,
    now: u64,
    ended: Vec<Event>,
    /// What IPv6 reads, once it is there (`with_v6`).
    v6: Reading,
}

impl Line {
    fn new() -> Self {
        let mut m = Monitor::new();
        m.set_target(Target::Gateway, true);
        m.set_target(Target::V4, true);
        Line { m, now: 5 * ROUND_NS, ended: Vec::new(), v6: Us(12_000) }
    }

    fn with_v6() -> Self {
        let mut l = Self::new();
        l.m.set_target(Target::V6, true);
        l
    }

    /// `n` rounds that read `gw` and `net`, the router doing `local`.
    fn run(&mut self, n: u32, gw: Reading, net: Reading, local: Local) -> &mut Self {
        for _ in 0..n {
            // `local` belongs to the round that ends: start one, answer it,
            // and end it in the same step.
            let (ask, e) = self.m.round(self.now, Local::default());
            assert_eq!(e, None);
            for (t, seq) in ask.into_iter().flatten() {
                let r = [gw, net, self.v6][t as usize];
                if r != Off {
                    self.m.sent(t, seq, self.now);
                }
                if let Us(us) = r {
                    self.m.reply(t, seq, self.now + u64::from(us) * 1000);
                }
            }
            let e = self.m.finish(self.now, local);
            self.m.began = None;
            self.ended.extend(e);
            self.now += ROUND_NS;
        }
        self
    }

    fn calm(&mut self, n: u32) -> &mut Self {
        self.run(n, Us(4_000), Us(10_000), Local::default())
    }

    fn v6(&mut self, r: Reading) -> &mut Self {
        self.v6 = r;
        self
    }

    fn only(&self) -> Event {
        assert_eq!(self.ended.len(), 1, "{:?}", self.ended);
        self.ended[0]
    }
}

/// The cause of 5 slow rounds.
fn cause(gw: Reading, net: Reading, local: Local) -> Cause {
    let mut l = Line::new();
    l.calm(20).run(5, gw, net, local).calm(3);
    l.only().cause
}

#[test]
fn a_calm_line_has_no_events_and_a_usual_ping() {
    let mut l = Line::new();
    l.calm(9);
    assert_eq!(l.m.usual(Target::V4), None, "still learning");
    l.calm(200);
    assert_eq!((l.m.usual(Target::Gateway), l.m.usual(Target::V4)), (Some(4_000), Some(10_000)));
    assert_eq!(l.m.last(), [Us(4_000), Us(10_000), Off]);
    // Jitter below the threshold.
    l.run(20, Us(4_000), Us(30_000), Local::default());
    assert!(l.ended.is_empty() && l.m.current().is_none());
}

#[test]
fn an_event_from_its_first_slow_ping_to_its_last() {
    let mut l = Line::new();
    l.calm(20);
    let start = l.now;
    l.run(1, Us(40_000), Us(60_000), Local::default());
    assert_eq!(l.m.current(), None, "one slow ping is nothing yet");
    l.run(3, Us(50_000), Us(95_000), Local::default());
    assert_eq!(l.m.current().unwrap().families[0].unwrap().slow, 4);
    // A short break does not end it, and is part of it.
    l.calm(2).run(1, Lost, Lost, Local::default()).calm(2);
    assert!(l.ended.is_empty());
    l.calm(1);
    let e = l.only();
    assert_eq!((e.id, e.start_ns, e.rounds, e.cause), (1, start, 7, Cause::Isp));
    assert_eq!(e.families, [Some(Family { slow: 5, lost: 1, usual_us: 10_000, worst_us: 95_000 }), None]);
    assert_eq!(l.m.current(), None);
    assert_eq!(l.m.usual(Target::V4), Some(10_000), "not learned from the event");
}

#[test]
fn single_slow_or_lost_pings_are_no_events() {
    let mut l = Line::new();
    l.calm(20);
    for _ in 0..10 {
        l.run(1, Us(4_000), Lost, Local::default()).calm(1).run(1, Us(90_000), Us(90_000), Local::default()).calm(1);
    }
    assert!(l.ended.is_empty(), "{:?}", l.ended);
}

#[test]
fn causes() {
    let slow = Us(90_000);
    let quiet = Local::default();
    let full = Local { down: 900, ..quiet };
    assert_eq!(cause(slow, slow, quiet), Cause::Isp);
    assert_eq!(cause(Lost, Lost, quiet), Cause::Isp);
    assert_eq!(cause(slow, slow, full), Cause::LineFull);
    assert_eq!(cause(slow, slow, Local { up: 850, ..quiet }), Cause::LineFull);
    assert_eq!(cause(Us(4_000), slow, quiet), Cause::Beyond);
    assert_eq!(cause(Us(4_000), slow, full), Cause::Beyond, "a full line slows the gateway too");
    assert_eq!(cause(slow, slow, Local { cpu: 950, ..full }), Cause::Cpu);
    // 80 ms late, 40 of them in the router.
    assert_eq!(cause(slow, slow, Local { queue_us: 40_000, ..full }), Cause::Queue);
    assert_eq!(cause(slow, slow, Local { queue_us: 39_000, ..full }), Cause::LineFull);
    // Nothing answered: the queue says nothing.
    assert_eq!(cause(Lost, Lost, Local { queue_us: 0, ..quiet }), Cause::Isp);
}

#[test]
fn a_gateway_that_never_answers_blames_nobody() {
    for (local, want) in [(Local::default(), Cause::Outside), (Local { up: 990, ..Local::default() }, Cause::LineFull)] {
        for gw in [Lost, Off] {
            let mut l = Line::new();
            l.run(20, gw, Us(10_000), Local::default()).run(5, gw, Us(80_000), local);
            l.run(3, gw, Us(10_000), Local::default());
            assert_eq!(l.only().cause, want);
        }
    }
}

#[test]
fn a_slow_gateway_alone_is_no_problem() {
    let mut l = Line::new();
    l.calm(20).run(10, Us(200_000), Us(10_000), Local::default()).run(10, Lost, Us(10_000), Local::default());
    assert!(l.ended.is_empty());
    assert_eq!(l.m.usual(Target::Gateway), Some(4_000));
}

#[test]
fn a_target_that_never_answers_makes_no_events() {
    let mut l = Line::new();
    l.run(400, Us(4_000), Lost, Local::default());
    assert!(l.ended.is_empty() && l.m.current().is_none());
}

#[test]
fn a_lasting_change_becomes_the_usual_ping() {
    let mut l = Line::new();
    l.calm(20).run(MAX_ROUNDS, Us(4_000), Us(60_000), Local::default());
    assert_eq!(l.only().rounds, MAX_ROUNDS);
    l.run(60, Us(4_000), Us(60_000), Local::default());
    assert_eq!((l.ended.len(), l.m.usual(Target::V4)), (1, Some(60_000)));
}

#[test]
fn the_wan_going_down_ends_the_event() {
    let mut l = Line::new();
    l.calm(20).run(4, Lost, Lost, Local::default());
    assert_eq!(l.m.set_target(Target::Gateway, false), None);
    let e = l.m.set_target(Target::V4, false).unwrap();
    assert_eq!((e.cause, e.families[0].unwrap().lost), (Cause::WanDown, 4));
    assert_eq!((l.m.next_round(), l.m.events().count()), (None, 1));
    // Nothing under way: nothing ends.
    assert_eq!(l.m.set_target(Target::V4, true), None);
}

#[test]
fn replies_are_matched_by_number_and_time() {
    let mut m = Monitor::new();
    assert_eq!(m.next_round(), None);
    m.set_target(Target::V4, true);
    assert_eq!(m.next_round(), Some(0));
    let (ask, _) = m.round(ROUND_NS, Local::default());
    let [None, Some((t, seq)), None] = ask else { panic!("{ask:?}") };
    assert_eq!(m.next_round(), Some(2 * ROUND_NS));
    m.sent(t, seq, ROUND_NS);
    m.reply(t, seq.wrapping_sub(1), ROUND_NS + MS); // an older one's
    m.reply(Target::Gateway, seq, ROUND_NS + MS); // nobody asked
    m.reply(t, seq, ROUND_NS + 7 * MS);
    m.reply(t, seq, ROUND_NS + 9 * MS); // a duplicate
    let (ask, _) = m.round(2 * ROUND_NS, Local::default());
    assert_eq!(m.last(), [Off, Us(7_000), Off]);
    // The round lasted longer (a busy services task): too late is lost.
    let (t, seq) = ask[1].unwrap();
    m.sent(t, seq, 2 * ROUND_NS);
    m.reply(t, seq, 3 * ROUND_NS + 1);
    m.round(5 * ROUND_NS, Local::default());
    assert_eq!(m.last(), [Off, Lost, Off]);
}

#[test]
fn old_events_go() {
    let mut l = Line::new();
    l.calm(20);
    for _ in 0..EVENTS + 5 {
        l.run(2, Us(4_000), Lost, Local::default()).calm(3);
    }
    let ids: Vec<u32> = l.m.events().map(|e| e.id).collect();
    assert_eq!((ids.len(), ids[0], ids[EVENTS - 1]), (EVENTS, 6, EVENTS as u32 + 5));
}

#[test]
fn ipv6_alone_slow_or_dead_is_an_event_of_ipv6_alone() {
    for (r, worst, lost) in [(Us(90_000), 90_000, 0), (Lost, 0, 5)] {
        let mut l = Line::with_v6();
        l.calm(20).v6(r).calm(5).v6(Us(12_000)).calm(3);
        let e = l.only();
        assert_eq!(e.families, [None, Some(Family { slow: 5, lost, usual_us: 12_000, worst_us: worst })]);
        assert_eq!(e.cause, Cause::Beyond, "the gateway was fine");
        assert_eq!(l.m.usual(Target::V4), Some(10_000));
    }
}

#[test]
fn both_families_slow_are_one_event() {
    let mut l = Line::with_v6();
    let slow = Us(90_000);
    l.calm(20).v6(Us(70_000)).run(3, slow, slow, Local::default());
    l.v6(Us(12_000)).run(2, slow, slow, Local::default()).calm(3);
    let e = l.only();
    let [Some(v4), Some(v6)] = e.families else { panic!("{e:?}") };
    assert_eq!((v4.slow, v4.worst_us, v6.slow, v6.worst_us), (5, 90_000, 3, 70_000));
    assert_eq!((e.rounds, e.cause), (5, Cause::Isp));
}

#[test]
fn a_lost_ping_of_each_family_is_no_event() {
    let mut l = Line::with_v6();
    l.calm(20).run(1, Us(4_000), Lost, Local::default()).v6(Lost).calm(1).v6(Us(12_000)).calm(5);
    assert!(l.ended.is_empty());
    // And one of IPv6's does not make it part of an event of IPv4's.
    l.run(3, Us(4_000), Lost, Local::default()).v6(Lost).run(1, Us(4_000), Lost, Local::default());
    l.v6(Us(12_000)).calm(3);
    assert_eq!(l.only().families[1], None);
}

#[test]
fn ipv6_going_away_leaves_ipv4s_event() {
    let mut l = Line::with_v6();
    l.calm(20).v6(Lost).run(3, Lost, Lost, Local::default());
    assert_eq!(l.m.set_target(Target::V6, false), None);
    assert!(l.m.current().is_some());
    assert_eq!(l.m.set_target(Target::V4, false).unwrap().cause, Cause::WanDown);
    // A line with IPv6 only works too.
    let mut l = Line::with_v6();
    l.m.set_target(Target::V4, false);
    l.calm(20).v6(Us(80_000)).calm(4).v6(Us(12_000)).calm(3);
    assert!(l.only().families[1].is_some());
}

#[test]
fn a_target_that_goes_leaves_no_reading() {
    let mut l = Line::new();
    l.calm(20);
    l.m.set_target(Target::Gateway, false);
    assert_eq!(l.m.last(), [Off, Us(10_000), Off]);
    l.m.set_target(Target::V4, false);
    assert_eq!(l.m.last(), [Off; 3]);
}

#[test]
fn rounds_without_an_internet_ping_say_nothing() {
    let quiet = Local::default();
    // They do not end an event, however many.
    let mut l = Line::new();
    l.calm(20).run(3, Lost, Lost, quiet).run(20, Off, Off, quiet).run(20, Us(4_000), Off, quiet);
    assert!(l.ended.is_empty() && l.m.current().is_some());
    l.run(1, Lost, Lost, quiet).calm(3);
    assert_eq!(l.only().families[0].unwrap().lost, 4);
    // Nor do they keep one from beginning.
    let mut l = Line::new();
    l.calm(20).run(1, Lost, Lost, quiet).run(1, Off, Off, quiet).run(1, Lost, Lost, quiet);
    assert!(l.m.current().is_some());
    // One slow ping is not remembered for ever.
    let mut l = Line::new();
    l.calm(20).run(1, Lost, Lost, quiet).run(MAX_ROUNDS, Off, Off, quiet).run(1, Lost, Lost, quiet);
    assert!(l.ended.is_empty() && l.m.current().is_none());
    // IPv4 answers, IPv6's were not sent: a good round.
    let mut l = Line::with_v6();
    l.calm(20).v6(Lost).calm(3).v6(Off).calm(3);
    assert_eq!(l.only().families[0], None);
}

#[test]
fn a_gateway_changed_for_good_is_learned_again() {
    let quiet = Local::default();
    // Farther away now: then it is no longer slow.
    let mut l = Line::new();
    l.calm(20).run(MAX_ROUNDS + 60, Us(40_000), Us(10_000), quiet);
    assert_eq!(l.m.usual(Target::Gateway), Some(40_000));
    l.run(5, Us(40_000), Us(90_000), quiet).run(3, Us(40_000), Us(10_000), quiet);
    assert_eq!(l.only().cause, Cause::Beyond);
    // It answers pings no more: it says nothing about where.
    let mut l = Line::new();
    l.calm(20).run(MAX_ROUNDS, Lost, Us(10_000), quiet).run(5, Lost, Us(90_000), quiet).run(3, Lost, Us(10_000), quiet);
    assert_eq!(l.only().cause, Cause::Outside);
    // Slow for a while only: its usual ping stays.
    let mut l = Line::new();
    l.calm(20);
    for _ in 0..3 {
        l.run(MAX_ROUNDS - 1, Us(40_000), Us(10_000), quiet).calm(1);
    }
    assert_eq!(l.m.usual(Target::Gateway), Some(4_000));
}

#[test]
fn a_late_reply_among_lost_ones_is_not_the_queue() {
    let (quiet, queued) = (Local::default(), Local { queue_us: 40_000, ..Local::default() });
    let outage = |lost: u32, late: u32| {
        let mut l = Line::new();
        l.calm(20).run(lost, Lost, Lost, quiet).run(late, Us(60_000), Us(60_000), queued).calm(3);
        l.only().cause
    };
    assert_eq!(outage(29, 1), Cause::Isp);
    assert_eq!(outage(3, 3), Cause::Queue, "half of them");
}
