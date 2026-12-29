//! Transport keys (whitepaper §5.4.6) and their rotation.
//!
//! A [`Keypair`] splits into a [`SendKey`] (counter, encryption: the WAN TX
//! side, `dp_up`) and a [`RecvKey`] (replay window, decryption: the WAN RX
//! side, `dp_down`), so each direction can be owned by its own task
//! (docs/wireguard.md §4). [`Keyring`] keeps both halves of a peer's
//! current, previous and next keypairs with Linux's rotation rules, for a
//! single owner.

use core::ops::Range;
use zeroize::Zeroize;

use crate::crypto;
use crate::wire::{self, TAG_LEN, TRANSPORT_HEADER_LEN, TRANSPORT_OVERHEAD};
use crate::{Error, SEC};

/// The initiator starts a new handshake after this many messages.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// No message is sent or accepted with a counter at or past this
/// (2^64 − 2^13 − 1).
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
/// The initiator rekeys when sending with a key this old.
pub const REKEY_AFTER_TIME: u64 = 120 * SEC;
/// No key is used for longer than this.
pub const REJECT_AFTER_TIME: u64 = 180 * SEC;

/// The sending half: what the peer calls us (its index) and our counter.
pub struct SendKey {
    key: [u8; 32],
    receiver: u32,
    counter: u64,
    created: u64,
    initiator: bool,
}

impl Drop for SendKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// What sealing a packet tells the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// Message length (header + padded plaintext + tag).
    pub len: usize,
    /// Time for a new handshake (`Peer::initiate`, not a retry).
    pub rekey: bool,
}

impl SendKey {
    /// The peer's index for this session (the messages' receiver field).
    pub fn receiver(&self) -> u32 {
        self.receiver
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    /// Seal the packet at `buf[16..16 + len]` in place: pad it with zeros
    /// to [`wire::padded_len`]`(len, mtu)`, encrypt, write the header in
    /// front and the tag behind. `len` = 0 is a keepalive.
    pub fn seal(&mut self, buf: &mut [u8], len: usize, mtu: usize, now: u64) -> Result<Sealed, Error> {
        if now.saturating_sub(self.created) >= REJECT_AFTER_TIME {
            return Err(Error::Expired);
        }
        if self.counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::Exhausted);
        }
        let padded = if len == 0 { 0 } else { wire::padded_len(len, mtu) };
        let total = TRANSPORT_HEADER_LEN + padded + TAG_LEN;
        if buf.len() < total {
            return Err(Error::NoRoom);
        }
        let counter = self.counter;
        self.counter += 1;
        let body = TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + padded;
        buf[TRANSPORT_HEADER_LEN + len..body.end].fill(0);
        let tag = crypto::seal(&self.key, counter, &[], &mut buf[body.clone()]);
        buf[body.end..total].copy_from_slice(&tag);
        wire::put_type(buf, wire::TRANSPORT);
        buf[wire::T_RECEIVER..wire::T_RECEIVER + 4].copy_from_slice(&self.receiver.to_le_bytes());
        buf[wire::T_COUNTER..wire::T_COUNTER + 8].copy_from_slice(&counter.to_le_bytes());
        let age = now.saturating_sub(self.created);
        Ok(Sealed {
            len: total,
            rekey: counter >= REKEY_AFTER_MESSAGES || (self.initiator && age >= REKEY_AFTER_TIME),
        })
    }
}

/// The receiving half: our index for this session and the replay window.
pub struct RecvKey {
    key: [u8; 32],
    index: u32,
    window: ReplayWindow,
    created: u64,
    initiator: bool,
}

impl Drop for RecvKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// What opening a packet tells the receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The (padded) plaintext in the message; empty = keepalive. The
    /// inner IP header's length says how much of it is the packet.
    pub data: Range<usize>,
    /// The initiator's key nears its end: start a handshake
    /// (`Peer::rekey_on_receive`).
    pub rekey: bool,
}

/// The initiator rekeys on receiving with a key this old, so a new
/// session exists before the old one is rejected.
pub const REKEY_ON_RECEIVE_AGE: u64 = REJECT_AFTER_TIME - crate::timers::KEEPALIVE_TIMEOUT - crate::timers::REKEY_TIMEOUT;

impl RecvKey {
    /// Our index: transport messages with this receiver are for this key.
    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    /// Open the transport message `msg` in place. The counter is checked
    /// against the window before decrypting and recorded only after the
    /// tag verified, so forged packets cannot move the window.
    pub fn open(&mut self, msg: &mut [u8], now: u64) -> Result<Opened, Error> {
        if wire::classify(msg) != Some(wire::Kind::Transport) {
            return Err(Error::Malformed);
        }
        if wire::le32(msg, wire::T_RECEIVER) != self.index {
            return Err(Error::UnknownIndex);
        }
        let age = now.saturating_sub(self.created);
        if age >= REJECT_AFTER_TIME {
            return Err(Error::Expired);
        }
        let counter = wire::le64(msg, wire::T_COUNTER);
        if !self.window.check(counter) {
            return Err(Error::Replay);
        }
        let end = msg.len() - TAG_LEN;
        let (body, tag) = msg.split_at_mut(end);
        crypto::open(&self.key, counter, &[], &mut body[TRANSPORT_HEADER_LEN..], tag).map_err(|_| Error::Decrypt)?;
        if !self.window.accept(counter) {
            return Err(Error::Replay);
        }
        Ok(Opened {
            data: TRANSPORT_HEADER_LEN..end,
            rekey: self.initiator && age >= REKEY_ON_RECEIVE_AGE,
        })
    }
}

/// Both directions of one session.
pub struct Keypair {
    pub send: SendKey,
    pub recv: RecvKey,
}

impl Keypair {
    pub(crate) fn new(send: &[u8; 32], recv: &[u8; 32], local: u32, remote: u32, initiator: bool, now: u64) -> Self {
        Self {
            send: SendKey {
                key: *send,
                receiver: remote,
                counter: 0,
                created: now,
                initiator,
            },
            recv: RecvKey {
                key: *recv,
                index: local,
                window: ReplayWindow::default(),
                created: now,
                initiator,
            },
        }
    }

    /// We sent the initiation of this session.
    pub fn initiator(&self) -> bool {
        self.send.initiator
    }

    /// Our index for it.
    pub fn local_index(&self) -> u32 {
        self.recv.index
    }
}

/// Counter window (RFC 6479 style, as Linux): a ring of 64-bit words with
/// one word kept spare, so the window is `BITS − 64` counters.
#[derive(Clone)]
pub struct ReplayWindow {
    /// One more than the greatest counter accepted (0 = none yet).
    top: u64,
    ring: [u64; WORDS],
}

const WORDS: usize = 32;
const BITS: u64 = WORDS as u64 * 64;
/// Counters this far below the greatest one are still accepted once.
pub const WINDOW: u64 = BITS - 64;

impl Default for ReplayWindow {
    fn default() -> Self {
        Self { top: 0, ring: [0; WORDS] }
    }
}

impl ReplayWindow {
    /// Would `counter` be accepted? (No change.)
    pub fn check(&self, counter: u64) -> bool {
        if cfg!(feature = "replay-off") {
            return counter < REJECT_AFTER_MESSAGES;
        }
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        let c = counter + 1;
        if c + WINDOW < self.top {
            return false;
        }
        if c > self.top {
            return true;
        }
        let word = self.ring[((c >> 6) as usize) % WORDS];
        word & (1 << (c & 63)) == 0
    }

    /// Record `counter`; `false` if it was seen or is too old.
    pub fn accept(&mut self, counter: u64) -> bool {
        if cfg!(feature = "replay-off") {
            return counter < REJECT_AFTER_MESSAGES;
        }
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        let c = counter + 1;
        if c + WINDOW < self.top {
            return false;
        }
        let index = c >> 6;
        if c > self.top {
            let current = self.top >> 6;
            let clear = (index - current).min(WORDS as u64);
            for i in 1..=clear {
                self.ring[((current + i) as usize) % WORDS] = 0;
            }
            self.top = c;
        }
        let w = &mut self.ring[(index as usize) % WORDS];
        let bit = 1 << (c & 63);
        let fresh = *w & bit == 0;
        *w |= bit;
        fresh
    }
}

/// A peer's sessions, both directions together (Linux's three slots).
#[derive(Default)]
pub struct Keyring {
    current: Option<Keypair>,
    previous: Option<Keypair>,
    /// The responder's newest session, until the initiator uses it.
    next: Option<Keypair>,
}

impl Keyring {
    /// Add a session from a completed handshake. The initiator sends with
    /// it at once; the responder's waits in `next` until the first packet
    /// with it arrives (key confirmation). Returns the local indices of
    /// sessions dropped, which the caller frees.
    pub fn install(&mut self, kp: Keypair) -> [Option<u32>; 2] {
        let idx = |k: Option<Keypair>| k.map(|k| k.local_index());
        if kp.initiator() {
            let dropped_prev;
            let dropped_cur;
            if let Some(next) = self.next.take() {
                dropped_prev = idx(self.previous.replace(next));
                dropped_cur = idx(self.current.replace(kp));
            } else {
                let old = self.current.replace(kp);
                dropped_prev = idx(core::mem::replace(&mut self.previous, old));
                dropped_cur = None;
            }
            [dropped_prev, dropped_cur]
        } else {
            [idx(self.next.replace(kp)), idx(self.previous.take())]
        }
    }

    /// The key to send with.
    pub fn send_key(&mut self) -> Option<&mut SendKey> {
        self.current.as_mut().map(|k| &mut k.send)
    }

    /// Seal with the current session (see [`SendKey::seal`]).
    pub fn seal(&mut self, buf: &mut [u8], len: usize, mtu: usize, now: u64) -> Result<Sealed, Error> {
        self.send_key().ok_or(Error::NoKey)?.seal(buf, len, mtu, now)
    }

    /// Open a transport message for one of our sessions. The first
    /// message on `next` makes it current (the previous current becomes
    /// previous); returns the dropped session's index too.
    pub fn open(&mut self, msg: &mut [u8], now: u64) -> Result<(Opened, Option<u32>), Error> {
        let index = wire::receiver(msg).ok_or(Error::Malformed)?;
        let has = |k: &Option<Keypair>| k.as_ref().is_some_and(|k| k.local_index() == index);
        if has(&self.current) {
            return Ok((self.current.as_mut().expect("checked").recv.open(msg, now)?, None));
        }
        if has(&self.previous) {
            return Ok((self.previous.as_mut().expect("checked").recv.open(msg, now)?, None));
        }
        if has(&self.next) {
            let opened = self.next.as_mut().expect("checked").recv.open(msg, now)?;
            let next = self.next.take();
            let old = core::mem::replace(&mut self.current, next);
            let dropped = core::mem::replace(&mut self.previous, old).map(|k| k.local_index());
            return Ok((opened, dropped));
        }
        Err(Error::UnknownIndex)
    }

    /// Our indices in use.
    pub fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        [&self.current, &self.previous, &self.next].into_iter().flatten().map(|k| k.local_index())
    }

    /// Drop every session (zeroed); returns their indices.
    pub fn clear(&mut self) -> [Option<u32>; 3] {
        let idx = |k: Option<Keypair>| k.map(|k| k.local_index());
        [idx(self.current.take()), idx(self.previous.take()), idx(self.next.take())]
    }

    /// A session to send with: [`Self::seal`] refuses a key past
    /// [`REJECT_AFTER_TIME`], though it stays here until the keys are zeroed.
    pub fn usable(&self, now: u64) -> bool {
        self.current
            .as_ref()
            .is_some_and(|k| now.saturating_sub(k.send.created) < REJECT_AFTER_TIME && k.send.counter < REJECT_AFTER_MESSAGES)
    }

    /// The current session (for status: age, counters), usable or not.
    pub fn current(&self) -> Option<&Keypair> {
        self.current.as_ref()
    }

    pub fn has_next(&self) -> bool {
        self.next.is_some()
    }
}

/// Room a sealed packet needs: header, padded plaintext, tag.
pub fn sealed_len(len: usize, mtu: usize) -> usize {
    if len == 0 {
        TRANSPORT_OVERHEAD
    } else {
        TRANSPORT_OVERHEAD + wire::padded_len(len, mtu)
    }
}
