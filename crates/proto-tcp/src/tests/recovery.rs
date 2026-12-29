//! Loss recovery, closed windows and closing, against a peer written out
//! segment by segment (review of 2026-12-29).

use super::{A, B, Link, Net, connected, pattern};
use crate::wire::{self, ACK, FIN, Header, RST, SYN};
use crate::{Handle, Socket, State, Tcp};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

const MSS: usize = 1460;

/// A server connection on side 1 whose client is the test: what the
/// server sends is logged and delivered to nobody.
struct Raw {
    n: Net,
    hs: Handle,
    /// The server's first data byte.
    base: u32,
}

impl Raw {
    fn syn(tx: usize, window: u16) -> Self {
        let mut n = Net::new(Link::default());
        n.cut[1] = true;
        let mut srv = Socket::new(4096, tx);
        srv.listen(80).unwrap();
        let hs = n.tcp[1].add(srv);
        let h = Header { sport: 5555, dport: 80, seq: 100, ack: 0, flags: SYN, window, mss: Some(MSS as u16) };
        n.inject(1, A, B, &h, &[]);
        Self { n, hs, base: 0 }
    }

    fn open(tx: usize, window: u16) -> Self {
        let mut r = Self::syn(tx, window);
        r.n.run(1);
        let (_, h, _) = r.n.log[0];
        assert_eq!(h.flags, SYN | ACK);
        r.base = h.seq.wrapping_add(1);
        r.ack(0, window);
        assert_eq!(r.sock().state(), State::Established);
        r
    }

    fn sock(&mut self) -> &mut Socket {
        self.n.tcp[1].get_mut(self.hs)
    }

    /// The client acknowledges `off` bytes and offers `window`.
    fn ack(&mut self, off: u32, window: u16) {
        let h = Header { sport: 5555, dport: 80, seq: 101, ack: self.base.wrapping_add(off), flags: ACK, window, mss: None };
        self.n.inject(1, A, B, &h, &[]);
    }

    /// (offset, length, flags) of what the server sent since log entry `from`.
    fn sent(&self, from: usize) -> Vec<(u32, usize, u8)> {
        self.n.log[from..].iter().map(|(_, h, l)| (h.seq.wrapping_sub(self.base), *l, h.flags)).collect()
    }

    /// Run `ms`, answering every segment with data or a FIN with `ack`.
    fn run_answering(&mut self, ms: u64, off: u32, window: u16) {
        for _ in 0..ms {
            let from = self.n.log.len();
            self.n.run(1);
            if self.sent(from).iter().any(|&(_, l, f)| l > 0 || f & FIN != 0) {
                self.ack(off, window);
            }
        }
    }
}

#[test]
fn a_probe_that_empties_the_queue_leaves_no_timer() {
    let mut r = Raw::open(4096, 10);
    r.sock().send_slice(&pattern(11, 1)).unwrap();
    r.n.run(1);
    r.ack(10, 0);
    let from = r.n.log.len();
    r.n.run(3000);
    assert!(r.sent(from).contains(&(10, 1, ACK | wire::PSH)), "no probe: {:?}", r.sent(from));
    // The probe's byte is taken, the window stays closed.
    r.ack(11, 0);
    assert_eq!(r.sock().send_queue(), 0);
    for _ in 0..5000 {
        r.n.run(1);
        let d = r.n.tcp[1].next_deadline(r.n.now);
        assert!(d.is_none_or(|t| t > r.n.now), "due at {d:?} with nothing to send at {}", r.n.now);
    }
    // More data is still probed for.
    r.sock().send_slice(b"x").unwrap();
    let from = r.n.log.len();
    r.n.run(5000);
    assert!(r.sent(from).iter().any(|s| (s.0, s.1) == (11, 1)));
}

#[test]
fn a_fin_into_a_closed_window_waits_for_its_timer() {
    let mut r = Raw::open(4096, 1000);
    r.sock().send_slice(&pattern(1000, 1)).unwrap();
    r.sock().close();
    r.n.run(1);
    let from = r.n.log.len();
    // The data filled the window, the FIN was not taken: every answer says so.
    for _ in 0..60_000 {
        r.ack(1000, 0);
        r.n.run(1);
    }
    let fins = r.sent(from).iter().filter(|s| s.2 & FIN != 0).count();
    assert!((3..=12).contains(&fins), "{fins} FINs in 60 s");
    // The window opens: the FIN goes at once, once.
    let from = r.n.log.len();
    r.ack(1000, 1000);
    r.n.run(20);
    let fins: Vec<_> = r.sent(from).into_iter().filter(|s| s.2 & FIN != 0).collect();
    assert_eq!(fins, [(1000, 0, ACK | FIN)]);
    r.ack(1001, 1000);
    assert_eq!(r.sock().state(), State::FinWait2);
}

/// A download to a client that acknowledges every segment and keeps what
/// comes out of order: 64 KB window, 10 ms round trip, a link of one
/// segment per 0.1 ms, so that the ACKs come one by one and the server
/// sends after each, as over a real cable. `lose(k)`: the k-th data
/// segment gets lost. Returns the payload bytes sent, the time it took in
/// ms and the fast retransmits.
fn download(tx: usize, len: usize, mut lose: impl FnMut(usize) -> bool) -> (usize, u64, u64) {
    let mut tcp = Tcp::new([2; 16]);
    let mut srv = Socket::new(4096, tx);
    srv.listen(80).unwrap();
    let hs = tcp.add(srv);
    let data = pattern(len, 9);
    let give = |tcp: &mut Tcp, now, ack: u32, flags, seq| {
        let h = Header { sport: 5555, dport: 80, seq, ack, flags, window: 0xffff, mss: Some(MSS as u16) };
        let mut b = [0u8; 64];
        let n = wire::write(&mut b, A, B, &h, &[], &[]).unwrap();
        tcp.receive(now, A, B, &b[..n]);
    };
    give(&mut tcp, 1000, 0, SYN, 100);
    let mut iss = 0;
    tcp.poll(1000, |e| {
        iss = e.header.seq;
        true
    });
    let base = iss.wrapping_add(1);
    give(&mut tcp, 1000, base, ACK, 101);
    let (mut queued, mut sent, mut k) = (0usize, 0usize, 0usize);
    let mut got = Vec::new();
    let mut later: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    // In flight, by time in 0.1 ms: segments (offset, payload) and ACKs.
    let mut to_client: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
    let mut to_server: VecDeque<(u64, u32)> = VecDeque::new();
    let (mut t, mut link_free) = (10_000u64, 0u64);
    while got.len() < len {
        t += 1;
        assert!(t < 1_200_000, "stuck at {} of {len}", got.len());
        while let Some((_, off, p)) = to_client.pop_front_if(|s| s.0 <= t) {
            later.entry(off).or_insert(p);
            while let Some((o, p)) = later.pop_first() {
                if o > got.len() {
                    later.insert(o, p);
                    break;
                }
                got.extend_from_slice(p.get(got.len() - o..).unwrap_or(&[]));
            }
            to_server.push_back((t + 50, base.wrapping_add(got.len() as u32)));
        }
        while let Some((_, ack)) = to_server.pop_front_if(|s| s.0 <= t) {
            give(&mut tcp, t / 10, ack, ACK, 101);
        }
        let s = tcp.get_mut(hs);
        if queued < len && s.can_send() {
            queued += s.send_slice(&data[queued..]).unwrap();
        }
        tcp.poll(t / 10, |e| {
            let mut b = vec![0u8; e.len()];
            e.write(&mut b).unwrap();
            let p = wire::parse(&b).unwrap().payload.to_vec();
            if !p.is_empty() {
                sent += p.len();
                k += 1;
                link_free = link_free.max(t) + 1;
                if !lose(k) {
                    to_client.push_back((link_free + 50, e.header.seq.wrapping_sub(base) as usize, p));
                }
            }
            true
        });
    }
    assert!(got == data, "corrupted");
    (sent, (t - 10_000) / 10, tcp.stats().fast_retransmits)
}

/// mgmt's send buffer, and more than the window.
const TX: [usize; 2] = [16 * 1024, 128 * 1024];
const LEN: usize = 4_000_000;

#[test]
fn one_lost_segment_is_sent_twice_and_nothing_else() {
    for tx in TX {
        let (clean, clean_ms, fast) = download(tx, LEN, |_| false);
        assert_eq!((clean, fast), (LEN, 0));
        let (sent, ms, fast) = download(tx, LEN, |k| k == 340);
        assert!(sent > LEN, "the loss must have happened");
        assert!(sent <= LEN + 2 * MSS, "sent {sent} bytes for {LEN}, {fast} fast retransmits");
        assert_eq!(fast, 1);
        // No timer was needed (200 ms at least).
        assert!(ms < clean_ms + 100, "{ms} ms against {clean_ms}");
    }
}

#[test]
fn several_losses_in_a_window_need_no_timer() {
    for tx in TX {
        let (_, clean_ms, _) = download(tx, LEN, |_| false);
        let (sent, ms, _) = download(tx, LEN, |k| [340, 342, 345].contains(&k));
        assert!((LEN + 2 * MSS..=LEN + 6 * MSS).contains(&sent), "sent {sent} bytes for {LEN}");
        assert!(ms < clean_ms + 150, "{ms} ms against {clean_ms}");
    }
}

#[test]
fn a_timeout_resends_a_window_at_most_twice() {
    for tx in TX {
        // Everything lost for more than a window: only the timer helps.
        let (sent, _, _) = download(tx, LEN, |k| (340..400).contains(&k));
        assert!(sent > LEN + 20 * MSS && sent <= LEN + 60 * MSS + 2 * 0xffff, "sent {sent} bytes for {LEN}");
    }
}

#[test]
fn a_closed_window_is_not_a_round_trip() {
    let mut r = Raw::open(4096, 1000);
    r.sock().set_timeout(Some(10_000));
    r.sock().send_slice(&pattern(1500, 1)).unwrap();
    r.n.run(1);
    r.ack(1000, 0);
    // 30 s closed, every probe answered; then it opens.
    r.run_answering(30_000, 1000, 0);
    assert!(r.n.tcp[1].stats().window_probes > 3);
    r.ack(1000, 1000);
    r.n.run(1);
    r.ack(1500, 1000);
    // The next segment is lost: again within a second, not after the pause.
    r.sock().send_slice(b"lost").unwrap();
    let from = r.n.log.len();
    r.n.run(1000);
    let times = r.sent(from).iter().filter(|s| (s.0, s.1) == (1500, 4)).count();
    assert!(times >= 2, "sent {times} times in 1 s");
}

#[test]
fn abort_then_remove_sends_the_rst() {
    let (mut n, hc, hs) = connected(Link { delay_ms: 2, ..Default::default() }, 4096, 4096);
    n.tcp[1].get_mut(hs).abort();
    n.tcp[1].remove(hs);
    assert!(n.tcp[1].next_deadline(n.now).is_some_and(|t| t <= n.now));
    n.run(5);
    assert_eq!(n.tcp[0].get(hc).state(), State::Closed);
    assert_eq!(n.tcp[1].stats().resets_sent, 1);
    // Without an abort a removed socket says nothing.
    let (mut n, hc, hs) = connected(Link { delay_ms: 2, ..Default::default() }, 4096, 4096);
    n.tcp[1].remove(hs);
    n.run(50);
    assert_eq!(n.tcp[0].get(hc).state(), State::Established);
    assert_eq!(n.tcp[1].stats().resets_sent, 0);
}

#[test]
fn close_during_the_handshake_finishes_it_first() {
    let mut r = Raw::syn(4096, 1000);
    r.sock().close(); // the SYN-ACK did not go out yet
    r.n.run(3500); // ... and gets lost, and sent again
    let sent: Vec<_> = r.n.log.iter().map(|(_, h, _)| h.flags).collect();
    assert!(sent.len() >= 2 && sent.iter().all(|&f| f == SYN | ACK), "{sent:x?}");
    r.base = r.n.log[0].1.seq.wrapping_add(1);
    let from = r.n.log.len();
    r.ack(0, 1000);
    assert_eq!(r.sock().state(), State::FinWait1);
    r.n.run(1);
    assert_eq!(r.sent(from), [(0, 0, ACK | FIN)]);
    r.ack(1, 1000);
    assert_eq!(r.sock().state(), State::FinWait2);
}

#[test]
fn closed_during_the_handshake_does_not_listen_again() {
    for reset in [true, false] {
        let mut r = Raw::syn(4096, 1000);
        r.n.run(1);
        r.sock().close();
        if reset {
            let h = Header { sport: 5555, dport: 80, seq: 101, ack: 0, flags: RST, window: 0, mss: None };
            r.n.inject(1, A, B, &h, &[]);
        } else {
            r.n.run(10 * 60_000);
        }
        assert_eq!(r.sock().state(), State::Closed, "reset {reset}");
    }
}

#[test]
fn a_shrunk_window_with_answered_probes_keeps_the_connection() {
    let mut r = Raw::open(8192, 6000);
    r.sock().send_slice(&pattern(6000, 1)).unwrap();
    r.n.run(1);
    // All of it lost, the peer takes its window back but answers.
    r.ack(0, 0);
    r.run_answering(30 * 60_000, 0, 0);
    assert_eq!(r.sock().state(), State::Established);
    // It opens again: everything arrives from the first byte.
    let from = r.n.log.len();
    r.ack(0, 6000);
    r.n.run(2);
    let bytes: usize = r.sent(from).iter().map(|s| s.1).sum();
    assert_eq!((r.sent(from)[0].0, bytes), (0, 6000));
}
