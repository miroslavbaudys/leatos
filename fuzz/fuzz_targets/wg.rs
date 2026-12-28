//! WireGuard (`crates/proto-wg`): two nodes exchanging real messages
//! (initiations, responses, cookie replies, transport) that the fuzzer
//! delivers in any order, replays, damages or replaces with raw bytes; the
//! checker under load or not; time steps and timers. Checks beyond "no
//! panic": a message changed in an authenticated part is never accepted;
//! no transport counter is accepted twice; decrypted data is what was
//! sent (with zero padding); at most three sessions per keyring. Peer
//! slots across config changes (`slots::plan`, a model of the kernel's
//! 8 slots): a kept key keeps its slot, no slot twice, the freed ones are
//! exactly the keys gone, a slot freed within the hold is taken only
//! when no other is free.
#![no_main]

use std::collections::HashSet;

use arbitrary::Arbitrary;
use leatos_fuzz::damage;
use libfuzzer_sys::fuzz_target;
use proto_wg::cookie::Checker;
use proto_wg::noise::{self, Identity};
use proto_wg::session::{self, Keyring};
use proto_wg::wire::{self, Kind};
use proto_wg::{Error, Peer, Rng, Tai64n};

const MTU: usize = 1420;

struct XorShift(u64);

impl Rng for XorShift {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 >> 24) as u8;
        }
    }
}

struct Side {
    id: Identity,
    checker: Checker,
    peer: Peer,
    ring: Keyring,
    rng: XorShift,
    index: u32,
    clock: u64,
    under_load: bool,
    /// (receiver, counter) of transport messages accepted.
    seen: HashSet<(u32, u64)>,
}

impl Side {
    fn new(private: [u8; 32], remote: [u8; 32], psk: Option<[u8; 32]>, seed: u64) -> Self {
        let id = Identity::new(private);
        Self {
            checker: Checker::new(&id),
            peer: Peer::new(&id, remote, psk, (seed % 30) as u16, seed),
            id,
            ring: Keyring::default(),
            rng: XorShift(seed | 1),
            index: (seed as u32) << 20,
            clock: 1_700_000_000,
            under_load: false,
            seen: HashSet::new(),
        }
    }

    fn next_index(&mut self) -> u32 {
        self.index = self.index.wrapping_add(1);
        self.index
    }

    fn initiate(&mut self, retry: bool, now: u64) -> Option<Vec<u8>> {
        let mut m = [0u8; wire::INITIATION_LEN];
        let i = self.next_index();
        self.clock += 1;
        let ts = Tai64n::from_unix(self.clock, 0);
        self.peer.initiate(&self.id, i, &ts, retry, now, &mut self.rng, &mut m).ok()?;
        Some(m.to_vec())
    }

    fn seal(&mut self, p: &[u8], now: u64) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; session::sealed_len(p.len(), MTU)];
        buf[16..16 + p.len()].copy_from_slice(p);
        let usable = self.ring.usable(now);
        let s = self.ring.seal(&mut buf, p.len(), MTU, now);
        assert_eq!(usable, s.is_ok(), "{s:?}");
        let s = s.ok()?;
        assert_eq!(s.len, buf.len());
        self.peer.on_sent(!p.is_empty(), now);
        Some(buf)
    }

    /// Ok(true) = the message was accepted (authenticated and consumed).
    fn receive(&mut self, msg: &[u8], src: &[u8], now: u64, out: &mut Vec<Vec<u8>>) -> Result<bool, Error> {
        let mut msg = msg.to_vec();
        match wire::classify(&msg).ok_or(Error::Malformed)? {
            Kind::Initiation | Kind::Response => {
                if let Err(e) = self.checker.check(&msg, src, now, self.under_load) {
                    if e == Error::NeedCookie {
                        out.push(self.checker.reply(&msg, src, now, &mut self.rng).to_vec());
                    }
                    return Err(e);
                }
                if wire::classify(&msg) == Some(Kind::Initiation) {
                    let init = noise::open_initiation(&self.id, &msg)?;
                    if init.remote_public() != &self.peer.public_key() {
                        return Err(Error::WrongPeer);
                    }
                    let mut r = [0u8; wire::RESPONSE_LEN];
                    let i = self.next_index();
                    let (kp, _) = self.peer.respond(init, i, now, &mut self.rng, &mut r)?;
                    self.ring.install(kp);
                    out.push(r.to_vec());
                } else {
                    let kp = self.peer.consume_response(&self.id, &msg, now)?;
                    self.ring.install(kp);
                    if let Some(k) = self.seal(&[], now) {
                        out.push(k);
                    }
                }
                Ok(true)
            }
            Kind::CookieReply => self.peer.consume_cookie_reply(&msg, now).map(|_| true),
            Kind::Transport => {
                let receiver = wire::receiver(&msg).unwrap();
                let counter = u64::from_le_bytes(msg[8..16].try_into().unwrap());
                let had_next = self.ring.has_next();
                let (o, _) = self.ring.open(&mut msg, now)?;
                assert!(self.seen.insert((receiver, counter)), "counter {counter} accepted twice");
                if had_next && !self.ring.has_next() {
                    self.peer.on_session_confirmed(now);
                }
                self.peer.on_received(!o.data.is_empty(), now);
                check_payload(&msg[o.data]);
                Ok(true)
            }
        }
    }
}

/// Payloads are [len lo, len hi, seed, f(seed, i)...]: check what came out.
fn payload(len: usize, seed: u8) -> Vec<u8> {
    let mut p: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(seed | 1).wrapping_add(seed)).collect();
    if len >= 3 {
        p[0..2].copy_from_slice(&(len as u16).to_le_bytes());
        p[2] = seed;
    }
    p
}

fn check_payload(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    assert!(data.len() >= 3 && data.len() % 16 == 0 || data.len() == MTU, "padded length {}", data.len());
    let len = u16::from_le_bytes([data[0], data[1]]) as usize;
    assert!(len <= data.len(), "length {len} in {}", data.len());
    assert_eq!(&data[..len], &payload(len, data[2])[..], "payload changed");
    assert!(data[len..].iter().all(|&b| b == 0), "padding not zero");
}

#[derive(Arbitrary, Debug)]
enum Op {
    Initiate { b: bool, retry: bool },
    Send { b: bool, len: u16, seed: u8 },
    /// Deliver in-flight message `which` (it stays: delivering again is a
    /// replay) to the other side, maybe damaged, from address `src`.
    Deliver { to_b: bool, which: u8, noise: Option<Vec<u8>>, src: u8 },
    Raw { to_b: bool, data: Vec<u8> },
    Load { b: bool, on: bool },
    Tick(u32),
    Poll { b: bool },
    /// A new peer list (keys from a small set, so they repeat) for the
    /// slot model.
    Reconfigure { keys: Vec<u8> },
}

const SLOTS: usize = 8;
const HOLD: u64 = 10_000_000_000;

/// The kernel's slot bookkeeping (`net::wg::Wg::configure`) around
/// `slots::plan`, with the invariants checked.
fn reconfigure(slots: &mut [Option<[u8; 32]>; SLOTS], since: &mut [u64; SLOTS], keys: &[u8], now: u64) {
    let new: Vec<[u8; 32]> = keys.iter().take(12).map(|k| [k % 12; 32]).collect();
    let p = proto_wg::slots::plan(&slots[..], &since[..], &new, now, HOLD);
    assert_eq!(p.slot_of.len(), new.len());
    let used: Vec<usize> = p.slot_of.iter().flatten().copied().collect();
    let mut uniq = used.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), used.len(), "a slot twice: {p:?}");
    for (i, k) in new.iter().enumerate() {
        if p.kept[i] {
            assert_eq!(slots[p.slot_of[i].unwrap()].as_ref(), Some(k), "kept elsewhere");
        } else if let Some(s) = p.slot_of[i] {
            assert!(slots[s].is_none() || p.freed.contains(&s), "took a busy slot");
        }
    }
    for s in 0..SLOTS {
        let gone = slots[s].is_some() && !p.slot_of.iter().zip(&p.kept).any(|(&o, &k)| k && o == Some(s));
        assert_eq!(p.freed.contains(&s), gone, "freed {s}");
    }
    // A slot inside its hold only when every free one is.
    let free_at = |s: usize| if p.freed.contains(&s) { now } else { since[s] };
    for (i, &o) in p.slot_of.iter().enumerate() {
        if let (false, Some(s)) = (p.kept[i], o)
            && free_at(s).saturating_add(HOLD) > now
        {
            let others_ready = (0..SLOTS).any(|t| {
                !used.contains(&t) && (slots[t].is_none() || p.freed.contains(&t)) && free_at(t).saturating_add(HOLD) <= now
            });
            assert!(!others_ready, "held slot {s} taken while another was ready: {p:?}");
        }
    }
    // Every key gets a slot while there are enough.
    assert_eq!(used.len(), new.len().min(SLOTS));
    for &s in &p.freed {
        slots[s] = None;
        since[s] = now;
    }
    for (i, &o) in p.slot_of.iter().enumerate() {
        if let Some(s) = o {
            slots[s] = Some(new[i]);
        }
    }
}

/// The part of a message whose change must make it fail.
fn authenticated(kind: Kind, len: usize) -> std::ops::Range<usize> {
    match kind {
        // Everything before mac2 (mac1 covers it; mac2 only under load).
        Kind::Initiation | Kind::Response => 0..len - 16,
        // The receiver index only picks the peer.
        Kind::CookieReply => 8..len,
        Kind::Transport => 0..len,
    }
}

fuzz_target!(|input: (u64, bool, Vec<Op>)| {
    let (seed, psk, ops) = input;
    let (ka, kb) = ([seed as u8 | 1; 32], [(seed >> 8) as u8 | 2; 32]);
    if ka == kb {
        return;
    }
    let psk = psk.then_some([7u8; 32]);
    let mut sides = [
        Side::new(ka, noise::public_key(&kb), psk, seed),
        Side::new(kb, noise::public_key(&ka), psk, seed.rotate_left(17)),
    ];
    // In flight towards side 0 and side 1.
    let mut flight: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    let mut now = 0u64;
    let (mut slots, mut since) = ([None; SLOTS], [0u64; SLOTS]);
    for op in ops.into_iter().take(300) {
        match op {
            Op::Reconfigure { keys } => reconfigure(&mut slots, &mut since, &keys, now),
            Op::Initiate { b, retry } => {
                if let Some(m) = sides[b as usize].initiate(retry, now) {
                    flight[!b as usize].push(m);
                }
            }
            Op::Send { b, len, seed } => {
                let len = match len as usize % (MTU + 1) {
                    1 | 2 => 3,
                    n => n,
                };
                let p = payload(len, seed);
                if let Some(m) = sides[b as usize].seal(&p, now) {
                    flight[!b as usize].push(m);
                }
            }
            Op::Deliver { to_b, which, noise, src } => {
                let q = &flight[to_b as usize];
                if q.is_empty() {
                    continue;
                }
                let orig = q[which as usize % q.len()].clone();
                let mut m = orig.clone();
                if let Some(n) = &noise {
                    damage(&mut m, n);
                }
                let mut out = Vec::new();
                let r = sides[to_b as usize].receive(&m, &[src % 4; 6], now, &mut out);
                if let (Ok(true), Some(kind)) = (r, wire::classify(&orig)) {
                    let range = authenticated(kind, orig.len());
                    assert_eq!(&m[range.clone()], &orig[range], "a changed {kind:?} was accepted");
                }
                flight[!to_b as usize].extend(out);
            }
            Op::Raw { to_b, data } => {
                let mut out = Vec::new();
                let r = sides[to_b as usize].receive(&data, &[0; 6], now, &mut out);
                // Random bytes never authenticate (a valid message would
                // need the keys).
                if wire::classify(&data) == Some(Kind::Transport) {
                    assert!(r.is_err() || data.len() < 32);
                }
                flight[!to_b as usize].extend(out);
            }
            Op::Load { b, on } => sides[b as usize].under_load = on,
            Op::Tick(ms) => now += u64::from(ms) * 1_000_000,
            Op::Poll { b } => {
                let s = &mut sides[b as usize];
                while let Some((a, _)) = s.peer.poll(now) {
                    match a {
                        proto_wg::timers::Action::SendInitiation { retry } => {
                            if let Some(m) = s.initiate(retry, now) {
                                flight[!b as usize].push(m);
                            }
                        }
                        proto_wg::timers::Action::SendKeepalive => {
                            if let Some(m) = s.seal(&[], now) {
                                flight[!b as usize].push(m);
                            }
                        }
                        proto_wg::timers::Action::ZeroKeys => {
                            s.ring.clear();
                        }
                        proto_wg::timers::Action::GiveUp => {}
                    }
                }
                if let Some(d) = s.peer.next_deadline() {
                    assert!(d >= now || s.peer.poll(now).is_none());
                }
            }
        }
        for s in &sides {
            assert!(s.ring.indices().count() <= 3);
        }
        for q in &mut flight {
            if q.len() > 32 {
                q.drain(..q.len() - 32);
            }
        }
    }
});
