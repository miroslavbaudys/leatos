extern crate std;
use super::*;
use std::vec::Vec;

/// Register values of a PHY; those not listed fail to read.
fn phy(regs: &[(u8, u16)]) -> impl FnMut(u8) -> Option<u16> + '_ {
    |r| regs.iter().find(|(n, _)| *n == r).map(|&(_, v)| v)
}

const UP: (u8, u16) = (BMSR, 0x796d);
/// Both ends offer everything up to 1 Gbit/s.
const GIGABIT: [(u8, u16); 4] = [(CTRL1000, 0x0300), (STAT1000, 0x0c00), (ANAR, 0x01e1), (ANLPAR, 0x45e1)];

fn with(aux: u16, rest: &[(u8, u16)]) -> Vec<(u8, u16)> {
    [&[UP, (AUX_STATUS, aux)], rest].concat()
}

#[test]
fn a_poll_of_dropped_frames_ends() {
    let mut calls = 0;
    let more = poll(
        64,
        || {
            calls += 1;
            assert!(calls <= 1000, "never ends");
            Received::<()>::Dropped
        },
        |()| panic!("no frame"),
    );
    assert!(more, "frames may be waiting: the interrupt must not be re-armed yet");
    assert_eq!(calls, 64);
}

#[test]
fn a_poll_takes_what_is_there() {
    let run = |ring: &[Received<u8>], budget| {
        let (mut it, mut got) = (ring.iter().copied(), Vec::new());
        let more = poll(budget, || it.next().unwrap_or(Received::Empty), |f| got.push(f));
        (more, got)
    };
    use Received::*;
    assert_eq!(run(&[], 4), (false, Vec::new()));
    assert_eq!(run(&[Frame(1), Dropped, Frame(2)], 4), (false, [1, 2].into()));
    assert_eq!(run(&[Frame(1), Dropped, Frame(2), Frame(3), Frame(4)], 4), (true, [1, 2, 3].into()));
}

#[test]
fn a_stuck_transmitter_is_noticed() {
    let mut w = TxWatch::default();
    assert!(!w.stuck(true), "the first look has nothing to compare with");
    w.complete();
    assert!(!w.stuck(true), "one frame went out");
    assert!(w.stuck(true));
    assert_eq!(w.report(), Some(1));
    // The restarted device gets a full interval.
    w.restarted();
    assert!(!w.stuck(true));
    assert!(w.stuck(true));
}

#[test]
fn an_idle_or_unplugged_transmitter_is_not_stuck() {
    let mut w = TxWatch::default();
    for _ in 0..5 {
        assert!(!w.stuck(false));
    }
    // Waiting, then the link was down for a look: starts again.
    assert!(!w.stuck(true));
    assert!(!w.stuck(false));
    assert!(!w.stuck(true));
}

#[test]
fn a_broken_card_does_not_fill_the_log() {
    let mut w = TxWatch::default();
    let mut lines = 0;
    for _ in 0..2000 {
        lines += u32::from(w.stuck(true) && w.report().is_some());
    }
    assert_eq!(lines, 10); // 1, 2, 4 … 512 of 1000
}

#[test]
fn a_counter_cleared_by_reading() {
    let mut c = DropCounter::new(true, 0);
    assert_eq!([5, 2, 0, 0].map(|n| c.since(n)), [5, 2, 0, 0]);
}

#[test]
fn a_counter_that_runs_on() {
    let mut c = DropCounter::new(false, 7);
    assert_eq!([7, 9, u32::MAX, 1].map(|n| c.since(n)), [0, 2, u32::MAX - 9, 2]);
}

#[test]
fn the_speed_the_phy_runs_at() {
    assert_eq!(bcm_link(phy(&with(0x0700, &GIGABIT))), Some((true, 1000, true)));
    // A broken pair: both ends offer 1 Gbit/s, the PHY went down to 100.
    assert_eq!(bcm_link(phy(&with(0x0500, &GIGABIT))), Some((true, 100, true)));
    assert_eq!(bcm_link(phy(&with(0x0100, &GIGABIT))), Some((true, 10, false)));
    // Every value: a speed that exists, or what both ends offer.
    for aux in 0..=u16::MAX {
        let (up, mbps, _) = bcm_link(phy(&with(aux, &GIGABIT))).unwrap();
        assert!(up && matches!(mbps, 10 | 100 | 1000));
    }
}

#[test]
fn without_a_reported_mode_the_best_both_offer() {
    assert_eq!(bcm_link(phy(&with(0, &GIGABIT))), Some((true, 1000, true)));
    let at = |lpa| [(CTRL1000, 0x0300), (STAT1000, 0), (ANAR, 0x01e1), (ANLPAR, lpa)];
    assert_eq!(bcm_link(phy(&with(0, &at(0x0101)))), Some((true, 100, true)));
    assert_eq!(bcm_link(phy(&with(0, &at(0x0081)))), Some((true, 100, false)));
    assert_eq!(bcm_link(phy(&with(0, &at(0x0041)))), Some((true, 10, true)));
    assert_eq!(bcm_link(phy(&with(0, &at(0x0021)))), Some((true, 10, false)));
    assert_eq!(bcm_link(phy(&with(0, &at(1)))), None);
}

#[test]
fn no_link() {
    assert_eq!(bcm_link(phy(&[(BMSR, 0x7949)])), Some((false, 0, false)));
}

/// Whichever read fails, the answer is right or "not known".
#[test]
fn a_failed_read_is_no_speed() {
    for (aux, right) in [(0x0700, (true, 1000, true)), (0, (true, 1000, true)), (0x0500, (true, 100, true))] {
        let regs = with(aux, &GIGABIT);
        for fail in 0..8 {
            let (mut n, mut read) = (0, phy(&regs));
            let got = bcm_link(|r| {
                n += 1;
                read(r).filter(|_| n != fail + 1)
            });
            assert!(got == Some(right) || (got.is_none() && n == fail + 1), "read {fail}: {got:?}");
        }
    }
}

#[test]
fn a_reset_that_fails_is_tried_less_and_less() {
    let mut r = Retry::default();
    assert!(!r.due() && !r.pending());
    let (mut tries, mut lines) = (Vec::new(), u32::from(r.failed().is_some()));
    for s in 1..=3600 {
        if r.due() {
            tries.push(s);
            lines += u32::from(r.failed().is_some());
        }
    }
    assert_eq!(tries[..7], [2, 6, 14, 30, 62, 126, 190]);
    // An hour: held up for 6 s in all, 6 lines.
    assert_eq!((tries.len(), lines), (60, 6));
    assert_eq!(r.done(), 61);
    assert!(!r.pending() && !r.due());
    // The next one starts from the beginning.
    r.failed();
    assert_eq!([r.due(), r.due()], [false, true]);
}
