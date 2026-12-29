//! A peer's timers (whitepaper §6, as Linux's `timers.c`): deadlines in
//! nanoseconds, driven by the events the caller reports and polled with
//! `now`. Tickless: [`Timers::next_deadline`] says when to poll again.

use crate::SEC;

/// Retransmit an unanswered initiation after this (+ jitter).
pub const REKEY_TIMEOUT: u64 = 5 * SEC;
/// Give up on a handshake after this long of retrying.
pub const REKEY_ATTEMPT_TIME: u64 = 90 * SEC;
/// Send a keepalive this long after receiving data with nothing sent.
pub const KEEPALIVE_TIMEOUT: u64 = 10 * SEC;
/// Retries before giving up (one more, as Linux counts):
/// REKEY_ATTEMPT_TIME / REKEY_TIMEOUT.
pub const MAX_TIMER_HANDSHAKES: u32 = (REKEY_ATTEMPT_TIME / REKEY_TIMEOUT) as u32;
/// Keys are zeroed this long after the last session was made.
pub const ZERO_KEYS_AFTER: u64 = 3 * crate::session::REJECT_AFTER_TIME;
/// Upper bound of the jitter added to handshake timers (Linux: HZ / 3).
pub const JITTER_MAX: u64 = SEC / 3;

/// What a timer asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send a handshake initiation; `retry` = a retransmission (not rate
    /// limited, counts as an attempt).
    SendInitiation { retry: bool },
    /// Send a keepalive (an empty transport message); without a usable
    /// key, a handshake instead.
    SendKeepalive,
    /// The handshake failed for REKEY_ATTEMPT_TIME: give up (drop what
    /// waits for it).
    GiveUp,
    /// Zero all keys and handshake state.
    ZeroKeys,
}

#[derive(Clone, Debug, Default)]
pub struct Timers {
    retransmit: Option<u64>,
    keepalive: Option<u64>,
    new_handshake: Option<u64>,
    zero_keys: Option<u64>,
    persistent: Option<u64>,
    /// Persistent keepalive interval (0 = off).
    pub persistent_interval: u64,
    attempts: u32,
    need_another_keepalive: bool,
    /// xorshift state for jitter (not security relevant).
    jitter: u64,
}

impl Timers {
    /// `seed` from the caller's randomness; `persistent_keepalive` in
    /// seconds (0 = off).
    pub fn new(seed: u64, persistent_keepalive: u16) -> Self {
        Self {
            persistent_interval: persistent_keepalive as u64 * SEC,
            jitter: seed | 1,
            ..Self::default()
        }
    }

    fn jitter(&mut self) -> u64 {
        let mut x = self.jitter;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.jitter = x;
        x % JITTER_MAX
    }

    /// A data packet (not a keepalive) was sent: expect something back.
    pub fn data_sent(&mut self, now: u64) {
        if self.new_handshake.is_none() {
            self.new_handshake = Some(now + KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + self.jitter());
        }
    }

    /// A data packet was received: answer within KEEPALIVE_TIMEOUT.
    pub fn data_received(&mut self, now: u64) {
        if self.keepalive.is_none() {
            self.keepalive = Some(now + KEEPALIVE_TIMEOUT);
        } else {
            self.need_another_keepalive = true;
        }
    }

    /// Any authenticated packet (data, keepalive, handshake) was sent.
    pub fn any_sent(&mut self) {
        self.keepalive = None;
    }

    /// Any authenticated packet was received.
    pub fn any_received(&mut self) {
        self.new_handshake = None;
    }

    /// Any authenticated packet passed in either direction.
    pub fn any_traversal(&mut self, now: u64) {
        if self.persistent_interval > 0 {
            self.persistent = Some(now + self.persistent_interval);
        }
    }

    /// A handshake that is no retransmission: it gets all the attempts,
    /// also after a give-up (as Linux).
    pub fn fresh_attempts(&mut self) {
        self.attempts = 0;
    }

    /// An initiation is out and the give-up not reached.
    pub fn handshaking(&self) -> bool {
        self.retransmit.is_some()
    }

    /// We sent an initiation.
    pub fn handshake_initiated(&mut self, now: u64) {
        self.retransmit = Some(now + REKEY_TIMEOUT + self.jitter());
    }

    /// A handshake completed (response consumed, or first packet on the
    /// responder's new session).
    pub fn handshake_complete(&mut self) {
        self.retransmit = None;
        self.attempts = 0;
    }

    /// New session keys exist.
    pub fn session_derived(&mut self, now: u64) {
        self.zero_keys = Some(now + ZERO_KEYS_AFTER);
    }

    /// A new persistent keepalive interval in seconds (0 = off), from
    /// `now`: the first one `interval` from now, none when off.
    pub fn set_persistent_keepalive(&mut self, secs: u16, now: u64) {
        self.persistent_interval = secs as u64 * SEC;
        self.persistent = (secs > 0).then(|| now + self.persistent_interval);
    }

    /// The keys are zeroed: stop everything but the persistent keepalive,
    /// which starts the next session, and the retransmission of a handshake
    /// under way (as Linux): it is newer than those keys.
    pub fn stop(&mut self) {
        *self = Self {
            retransmit: self.retransmit,
            attempts: if self.handshaking() { self.attempts } else { 0 },
            persistent: self.persistent,
            persistent_interval: self.persistent_interval,
            jitter: self.jitter,
            ..Self::default()
        };
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// The earliest deadline.
    pub fn next_deadline(&self) -> Option<u64> {
        [self.retransmit, self.keepalive, self.new_handshake, self.zero_keys, self.persistent]
            .into_iter()
            .flatten()
            .min()
    }

    /// The next expired timer's action, if any. Call until `None`.
    pub fn poll(&mut self, now: u64) -> Option<Action> {
        let due = |t: Option<u64>| t.is_some_and(|t| t <= now);
        if due(self.zero_keys) {
            self.zero_keys = None;
            return Some(Action::ZeroKeys);
        }
        if due(self.retransmit) {
            self.retransmit = None;
            if self.attempts > MAX_TIMER_HANDSHAKES {
                self.keepalive = None;
                if self.zero_keys.is_none() {
                    self.zero_keys = Some(now + ZERO_KEYS_AFTER);
                }
                return Some(Action::GiveUp);
            }
            self.attempts += 1;
            return Some(Action::SendInitiation { retry: true });
        }
        if due(self.new_handshake) {
            self.new_handshake = None;
            return Some(Action::SendInitiation { retry: false });
        }
        if due(self.keepalive) {
            self.keepalive = None;
            if self.need_another_keepalive {
                self.need_another_keepalive = false;
                self.keepalive = Some(now + KEEPALIVE_TIMEOUT);
            }
            return Some(Action::SendKeepalive);
        }
        if due(self.persistent) {
            // Armed again here, not only by the packet sent: that may fail
            // (no key any more, no WAN), and the peer behind a NAT is
            // reached by nothing else.
            self.persistent = (self.persistent_interval > 0).then(|| now + self.persistent_interval);
            return Some(Action::SendKeepalive);
        }
        None
    }
}
