//! Host tests: primitives, the replay window, the handshake between two
//! of our nodes (with the negative cases), cookies, key rotation, timers on
//! simulated time, cryptokey routing. `interop`: against boringtun.

extern crate std;

mod interop;

use alloc::vec;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::allowed_ips::AllowedIps;
use crate::cookie::Checker;
use crate::noise::{self, Identity};
use crate::session::{self, Keyring, ReplayWindow, WINDOW};
use crate::tai64n::Tai64n;
use crate::timers::{self, Action};
use crate::wire::{self, Kind};
use crate::{Error, Peer, Rng, SEC};

/// Deterministic randomness (xorshift64*).
pub(crate) struct TestRng(pub u64);

impl Rng for TestRng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
        }
    }
}

pub(crate) fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    TestRng(0x9e37_79b9_7f4a_7c15 ^ seed as u64).fill(&mut k);
    k
}

/// What a node does with a datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Out {
    /// Send this datagram back.
    Send(Vec<u8>),
    /// A packet out of the tunnel.
    Data(Vec<u8>),
    /// Consumed (keepalive, cookie).
    Nothing,
}

pub(crate) const MTU: usize = 1420;

/// One side of a tunnel with one peer: everything the kernel will wire up
/// (identity, checker, peer, keyring, index allocation).
pub(crate) struct Node {
    pub id: Identity,
    pub checker: Checker,
    pub peer: Peer,
    pub ring: Keyring,
    pub rng: TestRng,
    next_index: u32,
    pub under_load: bool,
    pub src: Vec<u8>,
    /// Seconds of the timestamps this node sends.
    pub clock: u64,
}

impl Node {
    pub fn new(private: [u8; 32], remote: [u8; 32], psk: Option<[u8; 32]>, seed: u64) -> Self {
        let id = Identity::new(private);
        Self {
            checker: Checker::new(&id),
            peer: Peer::new(&id, remote, psk, 0, seed),
            id,
            ring: Keyring::default(),
            rng: TestRng(seed | 1),
            next_index: (seed as u32) << 16 | 1,
            under_load: false,
            src: vec![192, 0, 2, 1, 0xca, 0x6c],
            clock: 1_800_000_000,
        }
    }

    fn index(&mut self) -> u32 {
        self.next_index += 1;
        self.next_index
    }

    pub fn initiate(&mut self, now: u64, retry: bool) -> Result<Vec<u8>, Error> {
        let mut msg = [0u8; wire::INITIATION_LEN];
        let i = self.index();
        self.clock += 1;
        let ts = Tai64n::from_unix(self.clock, 0);
        self.peer.initiate(&self.id, i, &ts, retry, now, &mut self.rng, &mut msg)?;
        Ok(msg.to_vec())
    }

    pub fn seal(&mut self, packet: &[u8], now: u64) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; session::sealed_len(packet.len(), MTU)];
        buf[16..16 + packet.len()].copy_from_slice(packet);
        let s = self.ring.seal(&mut buf, packet.len(), MTU, now)?;
        buf.truncate(s.len);
        self.peer.on_sent(!packet.is_empty(), now);
        Ok(buf)
    }

    /// `src`: the datagram's outer source, as the checker sees it.
    pub fn receive(&mut self, msg: &[u8], src: &[u8], now: u64) -> Result<Out, Error> {
        let mut msg = msg.to_vec();
        match wire::classify(&msg).ok_or(Error::Malformed)? {
            Kind::Initiation => {
                match self.checker.check(&msg, src, now, self.under_load) {
                    Err(Error::NeedCookie) => {
                        return Ok(Out::Send(self.checker.reply(&msg, src, now, &mut self.rng).to_vec()));
                    }
                    r => r?,
                }
                let init = noise::open_initiation(&self.id, &msg)?;
                if init.remote_public() != &self.peer.public_key() {
                    return Err(Error::WrongPeer);
                }
                let mut out = [0u8; wire::RESPONSE_LEN];
                let i = self.index();
                let (kp, _) = self.peer.respond(init, i, now, &mut self.rng, &mut out)?;
                self.ring.install(kp);
                Ok(Out::Send(out.to_vec()))
            }
            Kind::Response => {
                match self.checker.check(&msg, src, now, self.under_load) {
                    Err(Error::NeedCookie) => {
                        return Ok(Out::Send(self.checker.reply(&msg, src, now, &mut self.rng).to_vec()));
                    }
                    r => r?,
                }
                let kp = self.peer.consume_response(&self.id, &msg, now)?;
                self.ring.install(kp);
                Ok(Out::Send(self.seal(&[], now)?))
            }
            Kind::CookieReply => {
                self.peer.consume_cookie_reply(&msg, now)?;
                Ok(Out::Nothing)
            }
            Kind::Transport => {
                let had_next = self.ring.has_next();
                let (o, _) = self.ring.open(&mut msg, now)?;
                if had_next && !self.ring.has_next() {
                    self.peer.on_session_confirmed(now);
                }
                self.peer.on_received(!o.data.is_empty(), now);
                if o.data.is_empty() {
                    Ok(Out::Nothing)
                } else {
                    Ok(Out::Data(msg[o.data].to_vec()))
                }
            }
        }
    }
}

pub(crate) fn pair(psk: Option<[u8; 32]>) -> (Node, Node) {
    let (ka, kb) = (key(1), key(2));
    let a = Node::new(ka, noise::public_key(&kb), psk, 11);
    let b = Node::new(kb, noise::public_key(&ka), psk, 22);
    (a, b)
}

fn sent(o: Out) -> Vec<u8> {
    match o {
        Out::Send(m) => m,
        o => panic!("expected a datagram, got {o:?}"),
    }
}

/// A completes a handshake with B and confirms it; both can send.
fn handshake(a: &mut Node, b: &mut Node, now: u64) {
    let init = a.initiate(now, false).unwrap();
    let resp = sent(b.receive(&init, &a.src.clone(), now).unwrap());
    let keepalive = sent(a.receive(&resp, &b.src.clone(), now).unwrap());
    assert_eq!(keepalive.len(), wire::TRANSPORT_OVERHEAD);
    assert_eq!(b.receive(&keepalive, &a.src.clone(), now).unwrap(), Out::Nothing);
}

fn packet(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

// --- primitives ---------------------------------------------------------

#[test]
fn blake2s_known_answer() {
    // RFC 7693 Appendix B.
    let h = crate::crypto::hash(&[b"abc"]);
    let want = [
        0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B, 0xA3, 0x4E, 0xEB, 0x45, 0x2F, 0x37, 0x45, 0x8B,
        0x20, 0x9E, 0xD6, 0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C, 0x86, 0x67, 0x59, 0x82,
    ];
    assert_eq!(h, want);
    // Split input hashes like the concatenation.
    assert_eq!(crate::crypto::hash(&[b"a", b"bc"]), want);
}

#[test]
fn x25519_known_answer() {
    // RFC 7748 §6.1.
    let a: [u8; 32] = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let b_pub: [u8; 32] = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared: [u8; 32] = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(noise::public_key(&a), hex::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    let s = x25519_dalek::StaticSecret::from(a);
    assert_eq!(crate::crypto::dh(&s, &b_pub), Some(shared.into()));
    // Low-order point: refused.
    assert_eq!(crate::crypto::dh(&s, &[0; 32]), None);
}

fn hex<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn hmac_matches_rfc2104_definition() {
    // HMAC with a 32-byte key = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)) with
    // the key zero-padded to the 64-byte block.
    let k = key(7);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = crate::crypto::hash(&[&ipad, b"message"]);
    let want = crate::crypto::hash(&[&opad, &inner]);
    assert_eq!(crate::crypto::hmac(&k, &[b"mess", b"age"]), want);
}

/// The batched AEAD against the crate's, at every length around the batch
/// limits and up to a full packet; a changed bit anywhere is refused and
/// leaves the data as it was.
#[test]
fn batched_aead_matches_the_crate() {
    use crate::crypto::Batched;
    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
    let k = key(7);
    for len in 0..2100 {
        let (counter, aad) = (len as u64 * 0x0123_4567_89ab, packet(len % 40, 3));
        let plain = packet(len, 5);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let mut want = plain.clone();
        let tag = ChaCha20Poly1305::new_from_slice(&k)
            .unwrap()
            .encrypt_inout_detached(&nonce.into(), &aad, want.as_mut_slice().into())
            .unwrap();
        let mut got = plain.clone();
        assert_eq!(Batched::new(&k, counter).seal(&aad, &mut got), <[u8; 16]>::from(tag), "tag at {len}");
        assert_eq!(got, want, "ciphertext at {len}");
        if len > 0 {
            for i in [0, len / 3, len / 2, len - 1] {
                let mut bad = want.clone();
                bad[i] ^= 0x10;
                let before = bad.clone();
                assert!(Batched::new(&k, counter).open(&aad, &mut bad, &tag).is_err(), "byte {i} of {len}");
                assert_eq!(bad, before);
            }
        }
        let mut bad_tag = tag;
        bad_tag[len % 16] ^= 1;
        assert!(Batched::new(&k, counter).open(&aad, &mut got, &bad_tag).is_err());
        assert!(Batched::new(&k, counter + 1).open(&aad, &mut got, &tag).is_err());
        assert!(Batched::new(&k, counter).open(&aad, &mut got, &tag).is_ok());
        assert_eq!(got, plain, "plaintext at {len}");
    }
}

#[test]
fn tai64n_orders_and_whitens() {
    let a = Tai64n::from_unix(1_800_000_000, 0);
    let b = Tai64n::from_unix(1_800_000_000, 999_999_999);
    let c = Tai64n::from_unix(1_800_000_001, 0);
    assert!(a < b && b < c);
    assert_eq!(&a.0[..8], &(0x4000_0000_0000_000a_u64 + 1_800_000_000).to_be_bytes());
    // Within one 2^24 ns slot: the same label.
    assert_eq!(Tai64n::from_unix(5, 1), Tai64n::from_unix(5, (1 << 24) - 1));
}

#[test]
fn classify_checks_type_word_and_lengths() {
    let mut m = [0u8; wire::INITIATION_LEN];
    m[0] = 1;
    assert_eq!(wire::classify(&m), Some(Kind::Initiation));
    m[2] = 1; // reserved byte
    assert_eq!(wire::classify(&m), None);
    assert_eq!(wire::classify(&m[..147]), None);
    let mut t = [0u8; 32];
    t[0] = 4;
    assert_eq!(wire::classify(&t), Some(Kind::Transport));
    assert_eq!(wire::classify(&t[..31]), None);
    assert_eq!(wire::classify(&[3u8; 64]), None);
    assert_eq!(wire::classify(&[]), None);
}

#[test]
fn padding() {
    assert_eq!(wire::padded_len(1, MTU), 16);
    assert_eq!(wire::padded_len(16, MTU), 16);
    assert_eq!(wire::padded_len(17, MTU), 32);
    assert_eq!(wire::padded_len(1415, 1420), 1420);
    assert_eq!(wire::padded_len(1420, 1420), 1420);
    assert_eq!(wire::padded_len(1500, 1420), 1500);
    assert_eq!(session::sealed_len(0, MTU), 32);
    assert_eq!(session::sealed_len(20, MTU), 64);
}

// --- replay window ------------------------------------------------------

#[test]
fn replay_window() {
    let mut w = ReplayWindow::default();
    assert!(w.accept(0));
    assert!(!w.accept(0));
    assert!(w.accept(2));
    assert!(w.accept(1), "reordered within the window");
    assert!(!w.check(1) && !w.accept(1));
    // Far ahead: the old ones fall out.
    assert!(w.accept(10_000));
    assert!(!w.check(10_000 - WINDOW - 1), "too old");
    assert!(w.check(10_000 - WINDOW + 1));
    assert!(w.accept(10_000 - WINDOW + 1));
    assert!(!w.accept(10_000 - WINDOW + 1));
    for c in 9_000..10_000 {
        assert!(w.accept(c), "{c}");
    }
    for c in 9_000..=10_000 {
        assert!(!w.accept(c), "{c} again");
    }
    // A jump of less than the ring clears just the skipped words.
    assert!(w.accept(10_100));
    assert!(!w.accept(10_000));
    assert!(w.accept(10_050));
    // The end of the counter space.
    assert!(!w.accept(session::REJECT_AFTER_MESSAGES));
    assert!(w.accept(session::REJECT_AFTER_MESSAGES - 1));
}

#[test]
fn replay_window_every_order_small() {
    // Every counter once, in a scrambled order within the window: all
    // accepted, then none again.
    let mut w = ReplayWindow::default();
    let n = WINDOW;
    let mut order: Vec<u64> = (0..n).collect();
    let mut r = TestRng(5);
    for i in (1..order.len()).rev() {
        let mut b = [0u8; 8];
        r.fill(&mut b);
        order.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
    }
    // Accept the greatest first so every other one is within the window.
    assert!(w.accept(n - 1));
    for &c in &order {
        assert_eq!(w.accept(c), c != n - 1, "{c}");
    }
    for c in 0..n {
        assert!(!w.check(c));
    }
}

// --- handshake ----------------------------------------------------------

#[test]
fn handshake_and_transport() {
    for psk in [None, Some(key(9))] {
        let (mut a, mut b) = pair(psk);
        handshake(&mut a, &mut b, SEC);
        for len in [1, 20, 576, 1419, 1420] {
            let p = packet(len, len as u8);
            let m = a.seal(&p, 2 * SEC).unwrap();
            assert_eq!(m.len(), session::sealed_len(len, MTU));
            assert!(!m.windows(16).any(|w| p.len() >= 16 && w == &p[..16]), "plaintext visible");
            let Out::Data(got) = b.receive(&m, &a.src.clone(), 2 * SEC).unwrap() else { panic!() };
            assert_eq!(&got[..len], &p[..]);
            assert!(got[len..].iter().all(|&x| x == 0), "zero padding");
            let m = b.seal(&p, 2 * SEC).unwrap();
            let Out::Data(got) = a.receive(&m, &b.src.clone(), 2 * SEC).unwrap() else { panic!() };
            assert_eq!(&got[..len], &p[..]);
        }
    }
}

#[test]
fn responder_waits_for_key_confirmation() {
    let (mut a, mut b) = pair(None);
    let init = a.initiate(0, false).unwrap();
    let resp = sent(b.receive(&init, &a.src.clone(), 0).unwrap());
    assert_eq!(b.seal(b"x", 0), Err(Error::NoKey), "responder may not send yet");
    let ka = sent(a.receive(&resp, &b.src.clone(), 0).unwrap());
    // A sends at once.
    let m = a.seal(b"hello", 0).unwrap();
    b.receive(&ka, &a.src.clone(), 0).unwrap();
    assert!(b.seal(b"x", 0).is_ok());
    assert_eq!(b.receive(&m, &a.src.clone(), 0).unwrap(), Out::Data(packet_padded(b"hello")));
}

fn packet_padded(p: &[u8]) -> Vec<u8> {
    let mut v = p.to_vec();
    v.resize(wire::padded_len(p.len(), MTU), 0);
    v
}

#[test]
fn transport_replay_and_tamper() {
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    let m = a.seal(b"one", 0).unwrap();
    let mut bad = m.clone();
    bad[20] ^= 1;
    assert_eq!(b.receive(&bad, &a.src.clone(), 0), Err(Error::Decrypt));
    // The forged copy did not consume the counter.
    assert!(matches!(b.receive(&m, &a.src.clone(), 0), Ok(Out::Data(_))));
    assert_eq!(b.receive(&m, &a.src.clone(), 0), Err(Error::Replay));
    // Unknown receiver index.
    let mut other = a.seal(b"two", 0).unwrap();
    other[4] ^= 0xff;
    assert_eq!(b.receive(&other, &a.src.clone(), 0), Err(Error::UnknownIndex));
}

#[test]
fn initiation_replay_and_flood() {
    let (mut a, mut b) = pair(None);
    let init = a.initiate(0, false).unwrap();
    sent(b.receive(&init, &a.src.clone(), 0).unwrap());
    // The same initiation again (captured and replayed): stale timestamp.
    assert_eq!(b.receive(&init, &a.src.clone(), SEC), Err(Error::Stale));
    // A newer one within 20 ms: flood.
    let init2 = a.initiate(SEC + 5_000_000, true).unwrap();
    assert_eq!(b.receive(&init2, &a.src.clone(), SEC / 100), Err(Error::Flood));
    // Later: accepted.
    let init3 = a.initiate(2 * SEC, true).unwrap();
    sent(b.receive(&init3, &a.src.clone(), 2 * SEC).unwrap());
}

#[test]
fn initiation_rate_limit() {
    let (mut a, _) = pair(None);
    a.initiate(0, false).unwrap();
    assert_eq!(a.initiate(timers::REKEY_TIMEOUT - 1, false), Err(Error::RateLimited));
    assert!(a.initiate(timers::REKEY_TIMEOUT - 1, true).is_ok(), "retries are not limited");
    assert!(a.initiate(2 * timers::REKEY_TIMEOUT, false).is_ok());
}

#[test]
fn wrong_keys_are_refused() {
    // Initiation to a different responder key: mac1 fails at B.
    let (ka, kb, kc) = (key(1), key(2), key(3));
    let mut a = Node::new(ka, noise::public_key(&kc), None, 1);
    let mut b = Node::new(kb, noise::public_key(&ka), None, 2);
    let init = a.initiate(0, false).unwrap();
    assert_eq!(b.receive(&init, &a.src.clone(), 0), Err(Error::Mac1));

    // Right responder, but B expects another initiator: decrypts the static,
    // does not know it.
    let mut c = Node::new(kc, noise::public_key(&kb), None, 3);
    let init = c.initiate(0, false).unwrap();
    assert_eq!(b.receive(&init, &c.src.clone(), 0), Err(Error::WrongPeer));
    let s = noise::open_initiation(&b.id, &init).unwrap();
    assert_eq!(s.open_timestamp(b.peer.remote()).err(), Some(Error::WrongPeer));

    // A tampered static (mac1 recomputed would need the key: tamper and
    // skip the checker).
    let init = a.initiate(10 * SEC, false).unwrap();
    let mut t = init.clone();
    t[50] ^= 1;
    assert_eq!(noise::open_initiation(&b.id, &t).err(), Some(Error::Decrypt));

    // Pre-shared keys that differ: the initiator cannot open the response.
    let mut a = Node::new(ka, noise::public_key(&kb), Some(key(8)), 4);
    let mut b = Node::new(kb, noise::public_key(&ka), Some(key(9)), 5);
    let init = a.initiate(0, false).unwrap();
    let resp = sent(b.receive(&init, &a.src.clone(), 0).unwrap());
    assert_eq!(a.receive(&resp, &b.src.clone(), 0), Err(Error::Decrypt));

    // A response that is not for our pending index.
    let (mut a, mut b) = pair(None);
    let init = a.initiate(0, false).unwrap();
    let mut resp = sent(b.receive(&init, &a.src.clone(), 0).unwrap());
    resp[8] ^= 1;
    // mac1 no longer matches either; check the noise layer directly.
    assert_eq!(a.peer.consume_response(&a.id, &resp, 0).err(), Some(Error::NoHandshake));
}

#[test]
fn low_order_peer_key() {
    let mut a = Node::new(key(1), [0; 32], None, 1);
    assert_eq!(a.initiate(0, false), Err(Error::LowOrder));
}

#[test]
fn cookie_under_load() {
    let (mut a, mut b) = pair(None);
    b.under_load = true;
    let init = a.initiate(0, false).unwrap();
    let reply = sent(b.receive(&init, &a.src.clone(), 0).unwrap());
    assert_eq!(wire::classify(&reply), Some(Kind::CookieReply));
    assert_eq!(wire::receiver(&reply), wire::sender(&init));
    assert_eq!(a.receive(&reply, &b.src.clone(), 0).unwrap(), Out::Nothing);
    // A replayed cookie reply is not for the next message.
    assert_eq!(a.receive(&reply, &b.src.clone(), 0), Err(Error::NoHandshake));

    // The retry carries mac2 for A's address: accepted.
    let init = a.initiate(timers::REKEY_TIMEOUT, true).unwrap();
    // From another address the cookie is wrong: another cookie reply.
    let r = sent(b.receive(&init, &[198, 51, 100, 9, 0, 1], timers::REKEY_TIMEOUT).unwrap());
    assert_eq!(wire::classify(&r), Some(Kind::CookieReply));
    let resp = sent(b.receive(&init, &a.src.clone(), timers::REKEY_TIMEOUT).unwrap());
    assert_eq!(wire::classify(&resp), Some(Kind::Response));

    // The cookie expires for the sender after 115 s: mac2 zeros again.
    let late = timers::REKEY_TIMEOUT + 116 * SEC;
    let init = a.initiate(late, true).unwrap();
    assert!(init[132..].iter().all(|&x| x == 0));
    // Under load the responder's secret also rotated: cookie reply.
    let r = sent(b.receive(&init, &a.src.clone(), late + 10 * SEC).unwrap());
    assert_eq!(wire::classify(&r), Some(Kind::CookieReply));
}

#[test]
fn cookie_reply_tampered() {
    let (mut a, mut b) = pair(None);
    b.under_load = true;
    let init = a.initiate(0, false).unwrap();
    let mut reply = sent(b.receive(&init, &a.src.clone(), 0).unwrap());
    reply[40] ^= 1;
    assert_eq!(a.receive(&reply, &b.src.clone(), 0), Err(Error::Decrypt));
}

// --- rotation and expiry -------------------------------------------------

#[test]
fn rekey_keeps_old_session_for_packets_in_flight() {
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    let in_flight = a.seal(b"old", SEC).unwrap();
    let old_index = a.ring.current().unwrap().local_index();

    // A second handshake (A initiates again).
    handshake(&mut a, &mut b, 10 * SEC);
    assert_ne!(a.ring.current().unwrap().local_index(), old_index);
    // The packet sealed with the old session still opens (previous).
    assert!(matches!(b.receive(&in_flight, &a.src.clone(), 10 * SEC), Ok(Out::Data(_))));
    // Both directions work on the new session.
    let m = b.seal(b"new", 10 * SEC).unwrap();
    assert!(matches!(a.receive(&m, &b.src.clone(), 10 * SEC), Ok(Out::Data(_))));

    // B now initiates: roles swap.
    handshake(&mut b, &mut a, 20 * SEC);
    let m = a.seal(b"x", 20 * SEC).unwrap();
    assert!(matches!(b.receive(&m, &a.src.clone(), 20 * SEC), Ok(Out::Data(_))));
    assert!(a.ring.indices().count() <= 3);
}

#[test]
fn keyring_frees_indices() {
    let (mut a, mut b) = pair(None);
    let mut freed = Vec::new();
    for round in 0..4u64 {
        let now = round * 10 * SEC;
        let init = a.initiate(now, false).unwrap();
        let resp = sent(b.receive(&init, &a.src.clone(), now).unwrap());
        let kp = a.peer.consume_response(&a.id, &resp, now).unwrap();
        freed.extend(a.ring.install(kp).into_iter().flatten());
    }
    // 4 sessions installed, at most 2 kept (current + previous).
    assert_eq!(freed.len(), 2);
    assert_eq!(a.ring.indices().count(), 2);
    assert_eq!(a.ring.clear().into_iter().flatten().count(), 2);
}

#[test]
fn expiry_and_rekey_flags() {
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    let mut buf = vec![0u8; 64];
    let s = a.ring.seal(&mut buf, 4, MTU, session::REKEY_AFTER_TIME - 1).unwrap();
    assert!(!s.rekey);
    let s = a.ring.seal(&mut buf, 4, MTU, session::REKEY_AFTER_TIME).unwrap();
    assert!(s.rekey, "initiator rekeys after 120 s");
    let s = b.ring.seal(&mut buf, 4, MTU, session::REKEY_AFTER_TIME).unwrap();
    assert!(!s.rekey, "the responder does not");
    // Receiving at 165 s: the initiator asks once.
    let mut m = b.seal(b"late", session::REKEY_ON_RECEIVE_AGE).unwrap();
    let (o, _) = a.ring.open(&mut m, session::REKEY_ON_RECEIVE_AGE).unwrap();
    assert!(o.rekey);
    assert!(a.peer.rekey_on_receive());
    assert!(!a.peer.rekey_on_receive());
    // At 180 s nothing is sent or accepted with it.
    assert_eq!(a.ring.seal(&mut buf, 4, MTU, session::REJECT_AFTER_TIME), Err(Error::Expired));
    let mut m = b.seal(b"x", session::REJECT_AFTER_TIME - 1).unwrap();
    assert_eq!(a.ring.open(&mut m, session::REJECT_AFTER_TIME).err(), Some(Error::Expired));
}

#[test]
fn an_expired_key_is_not_usable() {
    let (mut a, mut b) = pair(None);
    assert!(!a.ring.usable(0));
    handshake(&mut a, &mut b, 0);
    assert!(a.ring.usable(session::REJECT_AFTER_TIME - 1));
    assert!(!a.ring.usable(session::REJECT_AFTER_TIME));
    assert!(a.ring.current().is_some(), "still there until ZeroKeys");
}

#[test]
fn handshake_limit_per_source() {
    use crate::limit::{BURST, Limiter, PER_SECOND, SOURCES};
    let ip = |n: u32| core::net::Ipv4Addr::from(0x0a00_0000 + n);
    let mut l = Limiter::default();
    // 1000 messages/s for 10 s from one address: the burst, then its rate.
    let ok = (0..10_000u64).filter(|i| l.allow(ip(1), i * SEC / 1000)).count() as u64;
    assert!((10 * PER_SECOND..=10 * PER_SECOND + BURST).contains(&ok), "{ok}");
    // Another one is not affected.
    assert!((0..BURST).all(|_| l.allow(ip(2), 10 * SEC)));
    assert!(!l.allow(ip(2), 10 * SEC));
    // Bounded; the flooding address is not the one forgotten.
    for n in 0..1000 {
        l.allow(ip(100 + n), 10 * SEC + u64::from(n));
        l.allow(ip(1), 10 * SEC + u64::from(n));
    }
    assert_eq!(l.len(), SOURCES);
    assert!(!l.allow(ip(1), 10 * SEC + 1000));
}

#[test]
fn endpoint_of_a_name_with_several_addresses() {
    use crate::endpoint::pick;
    let ip = |n: u8| core::net::Ipv4Addr::new(192, 0, 2, n);
    assert_eq!(pick(None, &[ip(2), ip(1)], false), Some(ip(2)));
    // Connected: another order changes nothing, a name that moved does.
    assert_eq!(pick(Some(ip(2)), &[ip(1), ip(2)], true), Some(ip(2)));
    assert_eq!(pick(Some(ip(2)), &[ip(3)], true), Some(ip(3)));
    // Not connected: every address gets its turn, in any order.
    assert_eq!(pick(Some(ip(1)), &[ip(3), ip(1), ip(2)], false), Some(ip(2)));
    assert_eq!(pick(Some(ip(2)), &[ip(1), ip(2), ip(3)], false), Some(ip(3)));
    assert_eq!(pick(Some(ip(3)), &[ip(2), ip(1), ip(3)], false), Some(ip(1)));
    assert_eq!(pick(Some(ip(1)), &[ip(1)], false), Some(ip(1)));
    assert_eq!(pick(Some(ip(1)), &[], true), None);
}

#[test]
fn seal_needs_room() {
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    let mut buf = vec![0u8; 16 + 20 + 15];
    assert_eq!(a.ring.seal(&mut buf, 20, MTU, 0), Err(Error::NoRoom));
}

// --- timers ---------------------------------------------------------------

/// Run a peer's timers from `from` to `to`, collecting (time, action).
fn run(p: &mut Peer, from: u64, to: u64) -> Vec<(u64, Action)> {
    let mut out = Vec::new();
    let mut now = from;
    while let Some(d) = p.next_deadline() {
        if d > to {
            break;
        }
        now = now.max(d);
        while let Some((a, _)) = p.poll(now) {
            out.push((now, a));
        }
    }
    out
}

/// A peer made anew with another pre-shared key: a recorded initiation is
/// still old, with the timestamp carried over; a newer one is answered.
#[test]
fn an_old_initiation_stays_old_with_a_new_psk() {
    let (mut a, mut b) = pair(None);
    let old = a.initiate(0, false).unwrap();
    b.receive(&old, &a.src.clone(), 0).unwrap();
    let seen = b.peer.last_timestamp();
    assert!(seen.is_some());
    let renewed = |t| Peer::new(&Identity::new(key(2)), noise::public_key(&key(1)), Some(key(9)), 0, 5).with_last_timestamp(t);
    b.peer = renewed(None);
    assert!(b.receive(&old, &a.src.clone(), 60 * SEC).is_ok(), "without it the check knows nothing");
    b.peer = renewed(seen);
    assert_eq!(b.receive(&old, &a.src.clone(), 60 * SEC), Err(Error::Stale));
    let new = a.initiate(60 * SEC, false).unwrap();
    assert!(b.receive(&new, &a.src.clone(), 60 * SEC).is_ok());
}

#[test]
fn timers_retransmit_then_give_up() {
    let (mut a, _) = pair(None);
    a.initiate(0, false).unwrap();
    let mut t = 0;
    let mut retries = 0;
    loop {
        let d = a.peer.next_deadline().unwrap();
        assert!(d - t >= timers::REKEY_TIMEOUT && d - t < timers::REKEY_TIMEOUT + timers::JITTER_MAX, "{}", d - t);
        t = d;
        match a.peer.poll(t).unwrap().0 {
            Action::SendInitiation { retry: true } => {
                retries += 1;
                a.initiate(t, true).unwrap();
            }
            Action::GiveUp => break,
            a => panic!("{a:?}"),
        }
    }
    assert_eq!(retries, timers::MAX_TIMER_HANDSHAKES + 1);
    // Roughly REKEY_ATTEMPT_TIME after the first.
    assert!((timers::REKEY_ATTEMPT_TIME..timers::REKEY_ATTEMPT_TIME + 20 * SEC).contains(&t), "{t}");
    assert_eq!(a.peer.pending_index(), None);
    // Keys are zeroed 540 s later.
    assert_eq!(a.peer.next_deadline(), Some(t + timers::ZERO_KEYS_AFTER));
}

/// The peer comes back after a give-up: the next handshake is retried like
/// the first, not sent once.
#[test]
fn timers_retry_again_after_a_give_up() {
    let (mut a, mut b) = pair(None);
    a.initiate(0, false).unwrap();
    let gave_up = loop {
        let now = a.peer.next_deadline().unwrap();
        match a.peer.poll(now).unwrap().0 {
            Action::SendInitiation { retry } => drop(a.initiate(now, retry).unwrap()),
            Action::GiveUp => break now,
            x => panic!("{x:?}"),
        }
    };
    // A packet for the peer a minute later; this initiation gets lost.
    let mut now = gave_up + 60 * SEC;
    a.initiate(now, false).unwrap();
    for lost in 0..3 {
        now = a.peer.next_deadline().unwrap();
        assert_eq!(a.peer.poll(now).unwrap().0, Action::SendInitiation { retry: true }, "after {lost} more losses");
        let m = a.initiate(now, true).unwrap();
        if lost == 2 {
            let r = sent(b.receive(&m, &a.src.clone(), now).unwrap());
            a.receive(&r, &b.src.clone(), now).unwrap();
        }
    }
    assert!(a.ring.usable(now));
}

/// The old keys are zeroed while a new handshake is under way: it goes on.
#[test]
fn timers_zero_keys_leaves_a_new_handshake() {
    for lost in [false, true] {
        let (mut a, mut b) = pair(None);
        handshake(&mut a, &mut b, 0);
        run(&mut a.peer, 0, 100 * SEC);
        let start = timers::ZERO_KEYS_AFTER - SEC;
        let mut m = a.initiate(start, false).unwrap();
        let mut now = timers::ZERO_KEYS_AFTER;
        assert_eq!(a.peer.poll(now).map(|x| x.0), Some(Action::ZeroKeys));
        a.ring.clear();
        if lost {
            now = a.peer.next_deadline().expect("the retransmission stays");
            assert!(now <= start + timers::REKEY_TIMEOUT + timers::JITTER_MAX);
            assert_eq!(a.peer.poll(now).unwrap().0, Action::SendInitiation { retry: true });
            m = a.initiate(now, true).unwrap();
        }
        let r = sent(b.receive(&m, &a.src.clone(), now).unwrap());
        a.receive(&r, &b.src.clone(), now).unwrap();
        assert!(a.ring.usable(now));
    }
    // Without one, nothing is left.
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    run(&mut a.peer, 0, timers::ZERO_KEYS_AFTER);
    assert_eq!((a.peer.pending_index(), a.peer.next_deadline()), (None, None));
}

#[test]
fn timers_keepalive_and_new_handshake() {
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    // B received data and sends nothing: keepalive after 10 s.
    let m = a.seal(b"ping", SEC).unwrap();
    b.receive(&m, &a.src.clone(), SEC).unwrap();
    let acts = run(&mut b.peer, SEC, SEC + timers::KEEPALIVE_TIMEOUT);
    assert_eq!(acts, vec![(SEC + timers::KEEPALIVE_TIMEOUT, Action::SendKeepalive)]);
    // A sent data and hears nothing: a new handshake after 15 s (+ jitter).
    let acts = run(&mut a.peer, SEC, SEC + 16 * SEC);
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].1, Action::SendInitiation { retry: false });
    assert!(acts[0].0 >= SEC + 15 * SEC);
    // A reply in time cancels it.
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    let m = a.seal(b"ping", SEC).unwrap();
    b.receive(&m, &a.src.clone(), SEC).unwrap();
    let r = b.seal(b"pong", 2 * SEC).unwrap();
    a.receive(&r, &b.src.clone(), 2 * SEC).unwrap();
    let acts = run(&mut a.peer, 2 * SEC, 30 * SEC);
    assert!(!acts.iter().any(|x| matches!(x.1, Action::SendInitiation { .. })), "{acts:?}");
}

#[test]
fn timers_zero_keys_and_persistent_keepalive() {
    let (ka, kb) = (key(1), key(2));
    let id = Identity::new(ka);
    let mut p = Peer::new(&id, noise::public_key(&kb), None, 25, 7);
    p.on_received(false, 0);
    let acts = run(&mut p, 0, 60 * SEC);
    let times: Vec<u64> = acts.iter().map(|x| x.0).collect();
    assert_eq!(times, vec![25 * SEC, 50 * SEC], "goes on though nothing could be sent");
    // Zeroed keys do not end it.
    p.timers.session_derived(60 * SEC);
    let end = 60 * SEC + timers::ZERO_KEYS_AFTER;
    let acts = run(&mut p, 60 * SEC, end + 25 * SEC);
    assert!(acts.contains(&(end, Action::ZeroKeys)));
    assert!(acts.iter().any(|x| x.0 > end && x.1 == Action::SendKeepalive), "{acts:?}");
    let (mut a, mut b) = pair(None);
    handshake(&mut a, &mut b, 0);
    let acts = run(&mut b.peer, 0, timers::ZERO_KEYS_AFTER);
    assert_eq!(acts.last(), Some(&(timers::ZERO_KEYS_AFTER, Action::ZeroKeys)));
}

#[test]
fn persistent_keepalive_changed_live() {
    let id = Identity::new(key(1));
    let mut p = Peer::new(&id, noise::public_key(&key(2)), None, 0, 7);
    p.on_received(false, 0);
    assert!(run(&mut p, 0, 60 * SEC).is_empty(), "off: nothing");
    // Turned on at 60 s: the first one 10 s later, then every 10 s.
    p.timers.set_persistent_keepalive(10, 60 * SEC);
    let times: Vec<u64> = run(&mut p, 60 * SEC, 75 * SEC).iter().map(|x| x.0).collect();
    assert_eq!(times, vec![70 * SEC]);
    // Off again: no more.
    p.timers.set_persistent_keepalive(0, 75 * SEC);
    p.on_received(false, 76 * SEC);
    assert!(run(&mut p, 76 * SEC, 200 * SEC).is_empty());
}

// --- allowed IPs ----------------------------------------------------------

#[test]
fn allowed_ips_longest_match() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let mut t = AllowedIps::default();
    assert!(t.insert(ip("10.99.0.0"), 24, 1));
    assert!(t.insert(ip("10.99.0.7"), 32, 2));
    assert!(t.insert(ip("0.0.0.0"), 0, 3));
    assert!(t.insert(ip("10.99.0.129"), 25, 4)); // host bits cleared
    assert!(t.insert(ip("fd00:1::"), 64, 5));
    assert!(t.insert(ip("::"), 0, 6));
    assert!(!t.insert(ip("10.0.0.0"), 33, 9));
    assert_eq!(t.lookup(ip("10.99.0.7")), Some(&2));
    assert_eq!(t.lookup(ip("10.99.0.8")), Some(&1));
    assert_eq!(t.lookup(ip("10.99.0.200")), Some(&4));
    assert_eq!(t.lookup(ip("8.8.8.8")), Some(&3));
    assert_eq!(t.lookup(ip("fd00:1::5")), Some(&5));
    assert_eq!(t.lookup(ip("2001:db8::1")), Some(&6));
    // Reassigning a prefix moves it.
    t.insert(ip("10.99.0.7"), 32, 1);
    assert_eq!(t.lookup(ip("10.99.0.7")), Some(&1));
    t.remove(&1);
    assert_eq!(t.lookup(ip("10.99.0.7")), Some(&3));
    t.remove(&3);
    t.remove(&6);
    assert_eq!(t.lookup(ip("8.8.8.8")), None);
    assert_eq!(t.len(), 2);
}
