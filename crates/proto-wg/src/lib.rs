//! WireGuard (the whitepaper, Donenfeld, NDSS 2017; docs/wireguard.md §5),
//! sans-IO: bytes, `now` (monotonic nanoseconds) and randomness in, bytes
//! and events out.
//!
//! - [`noise`]: Noise_IKpsk2 initiator and responder, [`noise::Identity`]
//!   (our static key) and [`noise::Remote`] (a peer's)
//! - [`cookie`]: mac1 / mac2, the responder's [`cookie::Checker`] and the
//!   sender's [`cookie::CookieState`]
//! - [`session`]: transport keys ([`session::SendKey`] / [`session::RecvKey`],
//!   separate so two tasks can own one direction each), the replay window
//!   and the per-peer [`session::Keyring`] (current, previous, next)
//! - [`timers`]: the per-peer timer state machine (whitepaper §6)
//! - [`peer`]: a peer's control plane: handshakes, timestamps, cookies,
//!   timers
//! - [`allowed_ips`]: cryptokey routing, longest match
//! - [`slots`]: which peer slot each peer keeps across a config change
//! - [`wire`]: the four message formats
//!
//! The kernel allocates the 32-bit local session indices and owns the
//! endpoint (outer address); everything here is plain data.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod allowed_ips;
pub mod cookie;
pub mod endpoint;
pub mod limit;
mod crypto;
pub mod noise;
pub mod peer;
pub mod session;
pub mod slots;
pub mod tai64n;
pub mod timers;
pub mod wire;

/// The tunnel's MTU without a configured one or a smaller WAN:
/// WireGuard's usual, fits an Ethernet WAN and PPPoE alike.
pub const DEFAULT_MTU: u16 = 1420;

/// What the tunnel adds to a packet: IPv4 + UDP headers, the transport
/// message's header and tag.
pub const OVERHEAD: u16 = 20 + 8 + 16 + 16;

/// The tunnel's MTU: the configured one, else what fits the WAN's (at
/// most [`DEFAULT_MTU`], at least IPv6's minimum, so below a WAN of 1340
/// full-size packets do not fit).
pub fn tunnel_mtu(configured: Option<u16>, wan: u16) -> u16 {
    configured.unwrap_or(DEFAULT_MTU.min(wan.saturating_sub(OVERHEAD))).clamp(1280, 1440)
}

#[cfg(test)]
mod mtu_tests {
    use super::tunnel_mtu;

    #[test]
    fn tunnel_mtu_follows_a_small_wan_unless_configured() {
        assert_eq!(tunnel_mtu(None, 1500), 1420);
        assert_eq!(tunnel_mtu(None, 1492), 1420);
        assert_eq!(tunnel_mtu(None, 1480), 1420);
        assert_eq!(tunnel_mtu(None, 1460), 1400);
        assert_eq!(tunnel_mtu(None, 1300), 1280);
        assert_eq!(tunnel_mtu(None, 0), 1280);
        assert_eq!(tunnel_mtu(Some(1420), 1400), 1420);
        assert_eq!(tunnel_mtu(Some(9000), 1500), 1440);
    }
}

#[cfg(test)]
mod tests;

pub use noise::{Identity, Remote};
pub use peer::Peer;
pub use session::{Keypair, Keyring, RecvKey, SendKey};
pub use tai64n::Tai64n;

/// The port WireGuard listens on by convention.
pub const DEFAULT_PORT: u16 = 51820;

/// Nanoseconds per second, for the protocol constants.
pub(crate) const SEC: u64 = 1_000_000_000;

/// Randomness for ephemeral keys, cookie secrets and nonces, and timer
/// jitter (the kernel's `entropy`).
pub trait Rng {
    fn fill(&mut self, out: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> Rng for F {
    fn fill(&mut self, out: &mut [u8]) {
        self(out)
    }
}

/// Why a message was refused. Each maps to one drop reason / counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Wrong length, type or reserved bytes.
    Malformed,
    /// mac1 does not match (not for us, or garbage).
    Mac1,
    /// Under load and mac2 missing or stale: answer with a cookie reply.
    NeedCookie,
    /// An AEAD tag did not verify.
    Decrypt,
    /// A Diffie-Hellman result was all zeros (low-order point).
    LowOrder,
    /// The initiation's static key is not this peer's.
    WrongPeer,
    /// The handshake timestamp is not newer than the last accepted one
    /// (a replayed initiation).
    Stale,
    /// Initiations from this peer faster than [`peer::INITIATIONS_PER_SECOND`].
    Flood,
    /// A response or cookie reply without a matching initiation of ours.
    NoHandshake,
    /// No transport key for this receiver index.
    UnknownIndex,
    /// The transport key is older than `REJECT_AFTER_TIME`.
    Expired,
    /// The send counter reached `REJECT_AFTER_MESSAGES`.
    Exhausted,
    /// A counter seen before or too old for the window.
    Replay,
    /// No session to send with.
    NoKey,
    /// The buffer has no room for header, padding or tag.
    NoRoom,
    /// An initiation within `REKEY_TIMEOUT` of the last one.
    RateLimited,
}
