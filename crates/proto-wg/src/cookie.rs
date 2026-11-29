//! mac1, mac2 and cookie replies (whitepaper §5.3, §5.4.4, §5.4.7).
//!
//! Every initiation and response carries mac1 = MAC(HASH("mac1----" ‖
//! receiver's public key), message up to mac1): checking it costs one
//! BLAKE2s and needs no secret, so messages not meant for us are dropped
//! before any X25519. Under load the responder also wants mac2 =
//! MAC(cookie, message up to mac2), where the cookie = MAC(secret that
//! changes every 2 minutes, source address and port); a message without a
//! valid mac2 gets a cookie reply instead of a handshake. That proves the
//! source address before the expensive work.

use zeroize::Zeroize;

use crate::crypto;
use crate::noise::Identity;
use crate::wire::{self, COOKIE_REPLY_LEN};
use crate::{Error, Rng, SEC};

/// A cookie secret's lifetime.
pub const COOKIE_SECRET_MAX_AGE: u64 = 120 * SEC;
/// The sender keeps a cookie this much shorter than its lifetime.
pub const COOKIE_SECRET_LATENCY: u64 = 5 * SEC;

fn mac1_range(msg: &[u8]) -> (usize, usize) {
    let n = msg.len();
    (n - 32, n - 16)
}

/// The responder's checks, for our [`Identity`].
pub struct Checker {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    secret: [u8; 32],
    /// When `secret` was made; `None` = none yet.
    born: Option<u64>,
}

impl Drop for Checker {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Checker {
    pub fn new(id: &Identity) -> Self {
        Self {
            mac1_key: id.mac1_key,
            cookie_key: id.cookie_key,
            secret: [0; 32],
            born: None,
        }
    }

    fn secret_valid(&self, now: u64) -> bool {
        self.born.is_some_and(|b| now.saturating_sub(b) < COOKIE_SECRET_MAX_AGE)
    }

    fn cookie(&self, src: &[u8]) -> [u8; 16] {
        crypto::mac(&self.secret, &[src])
    }

    /// Check an initiation or response from `src` (the outer source address
    /// and port, in any fixed encoding). `Err(Mac1)`: drop silently;
    /// `Err(NeedCookie)`: answer with [`Checker::reply`].
    pub fn check(&self, msg: &[u8], src: &[u8], now: u64, under_load: bool) -> Result<(), Error> {
        match wire::classify(msg) {
            Some(wire::Kind::Initiation | wire::Kind::Response) => {}
            _ => return Err(Error::Malformed),
        }
        let (m1, m2) = mac1_range(msg);
        let mac1 = crypto::mac(&self.mac1_key, &[&msg[..m1]]);
        if !crypto::ct_eq(&mac1, &msg[m1..m2]) {
            return Err(Error::Mac1);
        }
        if !under_load {
            return Ok(());
        }
        if !self.secret_valid(now) {
            return Err(Error::NeedCookie);
        }
        let mac2 = crypto::mac(&self.cookie(src), &[&msg[..m2]]);
        if crypto::ct_eq(&mac2, &msg[m2..]) {
            Ok(())
        } else {
            Err(Error::NeedCookie)
        }
    }

    /// The cookie reply to `msg` (mac1 already checked) from `src`.
    pub fn reply(&mut self, msg: &[u8], src: &[u8], now: u64, rng: &mut impl Rng) -> [u8; COOKIE_REPLY_LEN] {
        if !self.secret_valid(now) {
            rng.fill(&mut self.secret);
            self.born = Some(now);
        }
        let (m1, m2) = mac1_range(msg);
        let mut out = [0u8; COOKIE_REPLY_LEN];
        wire::put_type(&mut out, wire::COOKIE_REPLY);
        // The receiver is the message's sender index (initiation and
        // response both have it at offset 4).
        out[wire::C_RECEIVER..wire::C_RECEIVER + 4].copy_from_slice(&msg[4..8]);
        let mut nonce = [0u8; 24];
        rng.fill(&mut nonce);
        out[wire::C_NONCE..wire::C_NONCE + 24].copy_from_slice(&nonce);
        let c = wire::C_COOKIE;
        let mut cookie = self.cookie(src);
        out[c..c + 16].copy_from_slice(&cookie);
        cookie.zeroize();
        let tag = crypto::xseal(&self.cookie_key, &nonce, &msg[m1..m2], &mut out[c..c + 16]);
        out[c + 16..c + 32].copy_from_slice(&tag);
        out
    }
}

/// The sender's side, per peer: mac1 / mac2 on what we send, and the
/// cookie from the peer's last cookie reply.
#[derive(Default)]
pub struct CookieState {
    /// The cookie and when it arrived.
    cookie: Option<([u8; 16], u64)>,
    /// mac1 of the last initiation or response we sent: the cookie reply's
    /// associated data.
    last_mac1: Option<[u8; 16]>,
}

impl Drop for CookieState {
    fn drop(&mut self) {
        if let Some((c, _)) = self.cookie.as_mut() {
            c.zeroize();
        }
    }
}

impl CookieState {
    /// Fill in mac1 and mac2 (zeros without a fresh cookie).
    pub(crate) fn stamp(&mut self, mac1_key: &[u8; 32], msg: &mut [u8], now: u64) {
        let (m1, m2) = mac1_range(msg);
        let mac1 = crypto::mac(mac1_key, &[&msg[..m1]]);
        msg[m1..m2].copy_from_slice(&mac1);
        self.last_mac1 = Some(mac1);
        let mac2 = match self.cookie {
            Some((c, at)) if now.saturating_sub(at) < COOKIE_SECRET_MAX_AGE - COOKIE_SECRET_LATENCY => {
                crypto::mac(&c, &[&msg[..m2]])
            }
            _ => [0; 16],
        };
        msg[m2..].copy_from_slice(&mac2);
    }

    /// Take the cookie from a cookie reply to our last message. The next
    /// initiation (the retransmission timer's) carries mac2.
    pub fn consume_reply(&mut self, remote_cookie_key: &[u8; 32], msg: &[u8], now: u64) -> Result<(), Error> {
        if wire::classify(msg) != Some(wire::Kind::CookieReply) {
            return Err(Error::Malformed);
        }
        let mac1 = self.last_mac1.ok_or(Error::NoHandshake)?;
        let nonce: [u8; 24] = msg[wire::C_NONCE..wire::C_NONCE + 24].try_into().expect("24");
        let c = wire::C_COOKIE;
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&msg[c..c + 16]);
        crypto::xopen(remote_cookie_key, &nonce, &mac1, &mut cookie, &msg[c + 16..c + 32]).map_err(|_| Error::Decrypt)?;
        self.cookie = Some((cookie, now));
        self.last_mac1 = None;
        Ok(())
    }

    /// A cookie is held (for tests and status).
    pub fn has_cookie(&self) -> bool {
        self.cookie.is_some()
    }
}
