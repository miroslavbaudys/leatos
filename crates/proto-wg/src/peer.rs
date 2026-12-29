//! One peer's control plane (the services task): its keys, the handshake
//! in progress, replay and flood checks on its initiations, cookies and
//! timers. Transport keys leave as [`Keypair`]s for the datapath; the
//! datapath reports back what it sent and received (`on_*`).

use crate::cookie::CookieState;
use crate::noise::{self, Identity, InitiationStatic, Pending, Remote};
use crate::session::Keypair;
use crate::tai64n::Tai64n;
use crate::timers::{Action, REKEY_TIMEOUT, Timers};
use crate::wire::{INITIATION_LEN, RESPONSE_LEN};
use crate::{Error, Rng, SEC};

/// At most this many initiations per second from one peer are consumed.
pub const INITIATIONS_PER_SECOND: u64 = 50;

pub struct Peer {
    remote: Remote,
    cookie: CookieState,
    pending: Option<Pending>,
    /// When we last sent an initiation (rate limit: one per REKEY_TIMEOUT
    /// unless retrying).
    last_initiation_sent: Option<u64>,
    /// Newest timestamp of an initiation we answered.
    last_timestamp: Option<Tai64n>,
    /// When we last consumed one of its initiations.
    last_initiation_consumed: Option<u64>,
    /// A rekey on receive was already asked for in this session.
    sent_lastminute_handshake: bool,
    /// When the last handshake completed (status).
    last_handshake: Option<u64>,
    pub timers: Timers,
}

impl Peer {
    /// `seed` for timer jitter; `persistent_keepalive` in seconds, 0 = off.
    pub fn new(id: &Identity, public: [u8; 32], psk: Option<[u8; 32]>, persistent_keepalive: u16, seed: u64) -> Self {
        Self {
            remote: Remote::new(id, public, psk),
            cookie: CookieState::default(),
            pending: None,
            last_initiation_sent: None,
            last_timestamp: None,
            last_initiation_consumed: None,
            sent_lastminute_handshake: false,
            last_handshake: None,
            timers: Timers::new(seed, persistent_keepalive),
        }
    }

    /// The newest initiation answered. A [`Peer`] made anew for the same
    /// key (another pre-shared key or port) must get it
    /// ([`Self::with_last_timestamp`]): the pre-shared key does not enter
    /// an initiation, so a recorded one would be answered again and its
    /// sender taken for the peer.
    pub fn last_timestamp(&self) -> Option<Tai64n> {
        self.last_timestamp
    }

    /// Initiations up to this one are old.
    pub fn with_last_timestamp(mut self, t: Option<Tai64n>) -> Self {
        self.last_timestamp = t;
        self
    }

    pub fn remote(&self) -> &Remote {
        &self.remote
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.remote.public_key()
    }

    /// Our index of the initiation waiting for a response.
    pub fn pending_index(&self) -> Option<u32> {
        self.pending.as_ref().map(|p| p.local_index())
    }

    pub fn last_handshake(&self) -> Option<u64> {
        self.last_handshake
    }

    /// Write an initiation into `msg`. Not a `retry`: at most one per
    /// REKEY_TIMEOUT (`Err(RateLimited)`, nothing to do), so a sender can
    /// call this whenever [`crate::session::Sealed::rekey`] is set. `timestamp` must grow across
    /// everything this static key ever sent (wall clock, or a stored
    /// counter). A previous pending initiation's index is returned for the
    /// caller to free.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate(
        &mut self,
        id: &Identity,
        local_index: u32,
        timestamp: &Tai64n,
        retry: bool,
        now: u64,
        rng: &mut impl Rng,
        msg: &mut [u8; INITIATION_LEN],
    ) -> Result<Option<u32>, Error> {
        if !retry {
            self.timers.fresh_attempts();
        }
        if !retry && self.last_initiation_sent.is_some_and(|t| now.saturating_sub(t) < REKEY_TIMEOUT) {
            return Err(Error::RateLimited);
        }
        let p = noise::initiate(id, &self.remote, &mut self.cookie, local_index, timestamp, now, rng, msg)?;
        let old = self.pending.replace(p).map(|p| p.local_index());
        self.last_initiation_sent = Some(now);
        self.timers.handshake_initiated(now);
        self.timers.any_sent();
        self.timers.any_traversal(now);
        Ok(old)
    }

    /// The response to our pending initiation (mac1 checked by the
    /// caller's [`crate::cookie::Checker`]): the session's keys. Send
    /// something with them right away (queued data, else a keepalive): the
    /// responder may send only after that.
    pub fn consume_response(&mut self, id: &Identity, msg: &[u8], now: u64) -> Result<Keypair, Error> {
        let p = self.pending.as_ref().ok_or(Error::NoHandshake)?;
        let kp = p.consume_response(id, &self.remote, msg, now)?;
        self.pending = None;
        self.timers.session_derived(now);
        self.completed(now);
        self.timers.any_received();
        self.timers.any_traversal(now);
        Ok(kp)
    }

    /// Answer an initiation from this peer: check the timestamp (strictly
    /// newer than the last answered: no replay) and the rate (≤ 50/s), write
    /// the response into `msg` and return the new session (the responder's:
    /// for [`crate::Keyring::install`], usable for sending after the
    /// initiator's first packet). A pending initiation of ours is dropped
    /// (its index returned in the second field for the caller to free).
    pub fn respond(
        &mut self,
        init: InitiationStatic,
        local_index: u32,
        now: u64,
        rng: &mut impl Rng,
        msg: &mut [u8; RESPONSE_LEN],
    ) -> Result<(Keypair, Option<u32>), Error> {
        let init = init.open_timestamp(&self.remote)?;
        if self.last_timestamp.is_some_and(|t| init.timestamp() <= t) {
            return Err(Error::Stale);
        }
        if self
            .last_initiation_consumed
            .is_some_and(|t| now.saturating_sub(t) < SEC / INITIATIONS_PER_SECOND)
        {
            return Err(Error::Flood);
        }
        self.last_timestamp = Some(init.timestamp());
        self.last_initiation_consumed = Some(now);
        let kp = noise::respond(init, &self.remote, &mut self.cookie, local_index, now, rng, msg)?;
        let old = self.pending.take().map(|p| p.local_index());
        self.timers.session_derived(now);
        self.timers.any_received();
        self.timers.any_sent();
        self.timers.any_traversal(now);
        Ok((kp, old))
    }

    /// A cookie reply for our last initiation or response.
    pub fn consume_cookie_reply(&mut self, msg: &[u8], now: u64) -> Result<(), Error> {
        let key = self.remote.cookie_key;
        self.cookie.consume_reply(&key, msg, now)
    }

    fn completed(&mut self, now: u64) {
        self.timers.handshake_complete();
        self.sent_lastminute_handshake = false;
        self.last_handshake = Some(now);
    }

    /// The responder's session got its first packet (the handshake is
    /// complete for the responder too).
    pub fn on_session_confirmed(&mut self, now: u64) {
        self.completed(now);
    }

    /// The datapath sent a transport message (`data`: not a keepalive).
    pub fn on_sent(&mut self, data: bool, now: u64) {
        if data {
            self.timers.data_sent(now);
        }
        self.timers.any_sent();
        self.timers.any_traversal(now);
    }

    /// The datapath received an authenticated transport message.
    pub fn on_received(&mut self, data: bool, now: u64) {
        if data {
            self.timers.data_received(now);
        }
        self.timers.any_received();
        self.timers.any_traversal(now);
    }

    /// [`crate::session::Opened::rekey`] was set: a handshake once per
    /// session.
    pub fn rekey_on_receive(&mut self) -> bool {
        if self.sent_lastminute_handshake {
            return false;
        }
        self.sent_lastminute_handshake = true;
        true
    }

    /// The next timer action (call until `None`). `GiveUp` also drops the
    /// pending handshake here, `ZeroKeys` one that is not retried any more;
    /// the caller clears the [`crate::Keyring`] on `ZeroKeys`. Returns a
    /// pending index to free.
    pub fn poll(&mut self, now: u64) -> Option<(Action, Option<u32>)> {
        let a = self.timers.poll(now)?;
        let freed = match a {
            Action::ZeroKeys => {
                self.timers.stop();
                // A handshake under way is newer than the keys: it goes on.
                self.pending.take_if(|_| !self.timers.handshaking()).map(|p| p.local_index())
            }
            Action::GiveUp => self.pending.take().map(|p| p.local_index()),
            _ => None,
        };
        Some((a, freed))
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.timers.next_deadline()
    }
}
