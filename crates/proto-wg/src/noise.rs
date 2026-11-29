//! Noise_IKpsk2 (whitepaper §5.4.2–§5.4.5): the handshake's two messages
//! and the transport keys they derive.
//!
//! Initiator: [`initiate`] → [`Pending`] → [`Pending::consume_response`].
//! Responder: [`open_initiation`] (one X25519 with our static key: who is
//! it?) → the caller finds the peer by [`InitiationStatic::remote_public`]
//! → [`InitiationStatic::open_timestamp`] (with that peer's precomputed
//! static-static secret) → replay / flood checks ([`crate::Peer`]) →
//! [`respond`]. mac1 / mac2 are checked before any of this
//! ([`crate::cookie::Checker`]) and stamped on what is sent
//! ([`crate::cookie::CookieState`]).

use x25519_dalek::StaticSecret;
use zeroize::Zeroize;

use crate::cookie::CookieState;
use crate::crypto::{self, CONSTRUCTION, IDENTIFIER, LABEL_COOKIE, LABEL_MAC1};
use crate::session::Keypair;
use crate::tai64n::Tai64n;
use crate::wire::{self, INITIATION_LEN, RESPONSE_LEN};
use crate::{Error, Rng};

/// Our static key pair, with the keys derived from our public key: mac1
/// on messages to us, cookie replies we send.
pub struct Identity {
    secret: StaticSecret,
    public: [u8; 32],
    pub(crate) mac1_key: [u8; 32],
    pub(crate) cookie_key: [u8; 32],
}

impl Identity {
    pub fn new(private: [u8; 32]) -> Self {
        let secret = StaticSecret::from(private);
        let public = crypto::public_of(&secret);
        Self {
            mac1_key: crypto::hash(&[LABEL_MAC1, &public]),
            cookie_key: crypto::hash(&[LABEL_COOKIE, &public]),
            secret,
            public,
        }
    }

    /// A fresh private key from `rng` (clamped when used, as X25519 does).
    pub fn generate(rng: &mut impl Rng) -> Self {
        let mut k = [0u8; 32];
        rng.fill(&mut k);
        let id = Self::new(k);
        k.zeroize();
        id
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }
}

/// The public key belonging to a private key.
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    crypto::public_of(&StaticSecret::from(*private))
}

/// A peer's static public key and pre-shared key, and what follows from
/// them for one [`Identity`].
pub struct Remote {
    public: [u8; 32],
    psk: [u8; 32],
    /// DH(our static, its static); `None` for a low-order key (no
    /// handshake possible either way).
    ss: Option<[u8; 32]>,
    /// mac1 key on messages to it.
    pub(crate) mac1_key: [u8; 32],
    /// Decrypts its cookie replies.
    pub(crate) cookie_key: [u8; 32],
}

impl Remote {
    pub fn new(id: &Identity, public: [u8; 32], psk: Option<[u8; 32]>) -> Self {
        Self {
            ss: crypto::dh(&id.secret, &public),
            psk: psk.unwrap_or([0; 32]),
            mac1_key: crypto::hash(&[LABEL_MAC1, &public]),
            cookie_key: crypto::hash(&[LABEL_COOKIE, &public]),
            public,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// A handshake is possible: the key is not a low-order point.
    pub fn usable(&self) -> bool {
        self.ss.is_some()
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.psk.zeroize();
        if let Some(ss) = self.ss.as_mut() {
            ss.zeroize();
        }
    }
}

/// The chaining key and hash before the first message (they depend only on
/// the responder's public key).
fn initial(responder: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let ck = crypto::hash(&[CONSTRUCTION]);
    let h = crypto::hash(&[&ck, IDENTIFIER]);
    (ck, crypto::hash(&[&h, responder]))
}

/// An initiation we sent, waiting for its response.
pub struct Pending {
    pub(crate) local_index: u32,
    ck: [u8; 32],
    h: [u8; 32],
    e: StaticSecret,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.h.zeroize();
    }
}

/// Write a handshake initiation to `remote` into `msg` (with mac1, and mac2
/// when `cookie` holds a fresh cookie).
#[allow(clippy::too_many_arguments)]
pub fn initiate(
    id: &Identity,
    remote: &Remote,
    cookie: &mut CookieState,
    local_index: u32,
    timestamp: &Tai64n,
    now: u64,
    rng: &mut impl Rng,
    msg: &mut [u8; INITIATION_LEN],
) -> Result<Pending, Error> {
    let ss = remote.ss.ok_or(Error::LowOrder)?;
    let (ck, h) = initial(&remote.public);
    let mut eb = [0u8; 32];
    rng.fill(&mut eb);
    let e = StaticSecret::from(eb);
    eb.zeroize();
    let e_pub = crypto::public_of(&e);

    msg.fill(0);
    wire::put_type(msg, wire::INITIATION);
    msg[wire::I_SENDER..wire::I_SENDER + 4].copy_from_slice(&local_index.to_le_bytes());
    msg[wire::I_EPHEMERAL..wire::I_EPHEMERAL + 32].copy_from_slice(&e_pub);
    let ck = crypto::kdf1(&ck, &e_pub);
    let h = crypto::hash(&[&h, &e_pub]);

    let mut es = crypto::dh(&e, &remote.public).ok_or(Error::LowOrder)?;
    let (ck, mut k) = crypto::kdf2(&ck, &es);
    es.zeroize();
    let s = wire::I_STATIC;
    msg[s..s + 32].copy_from_slice(&id.public);
    let tag = crypto::seal(&k, 0, &h, &mut msg[s..s + 32]);
    msg[s + 32..s + 48].copy_from_slice(&tag);
    let h = crypto::hash(&[&h, &msg[s..s + 48]]);

    let (ck, k2) = crypto::kdf2(&ck, &ss);
    k.zeroize();
    k = k2;
    let t = wire::I_TIMESTAMP;
    msg[t..t + 12].copy_from_slice(timestamp.as_bytes());
    let tag = crypto::seal(&k, 0, &h, &mut msg[t..t + 12]);
    msg[t + 12..t + 28].copy_from_slice(&tag);
    let h = crypto::hash(&[&h, &msg[t..t + 28]]);
    k.zeroize();

    cookie.stamp(&remote.mac1_key, msg, now);
    Ok(Pending { local_index, ck, h, e })
}

impl Pending {
    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Process the response (its mac1 checked, its receiver = our index)
    /// into the session's keys; we are the initiator.
    pub fn consume_response(&self, id: &Identity, remote: &Remote, msg: &[u8], now: u64) -> Result<Keypair, Error> {
        if wire::classify(msg) != Some(wire::Kind::Response) {
            return Err(Error::Malformed);
        }
        if wire::le32(msg, wire::R_RECEIVER) != self.local_index {
            return Err(Error::NoHandshake);
        }
        let sender = wire::le32(msg, wire::R_SENDER);
        let e_r: [u8; 32] = msg[wire::R_EPHEMERAL..wire::R_EPHEMERAL + 32].try_into().expect("32");
        let ck = crypto::kdf1(&self.ck, &e_r);
        let h = crypto::hash(&[&self.h, &e_r]);
        let mut ee = crypto::dh(&self.e, &e_r).ok_or(Error::LowOrder)?;
        let ck = crypto::kdf1(&ck, &ee);
        ee.zeroize();
        let mut se = crypto::dh(&id.secret, &e_r).ok_or(Error::LowOrder)?;
        let ck = crypto::kdf1(&ck, &se);
        se.zeroize();
        let (mut ck, mut tau, mut k) = crypto::kdf3(&ck, &remote.psk);
        let mut h = crypto::hash(&[&h, &tau]);
        tau.zeroize();
        let r = crypto::open(&k, 0, &h, &mut [], &msg[wire::R_EMPTY..wire::R_EMPTY + 16]);
        k.zeroize();
        h.zeroize();
        r.map_err(|_| Error::Decrypt)?;
        let (send, recv) = crypto::kdf2(&ck, &[]);
        ck.zeroize();
        Ok(Keypair::new(send, recv, self.local_index, sender, true, now))
    }
}

/// An initiation whose static key we decrypted: who sent it.
pub struct InitiationStatic {
    remote_public: [u8; 32],
    sender: u32,
    e_remote: [u8; 32],
    ck: [u8; 32],
    h: [u8; 32],
    timestamp: [u8; 28],
}

impl Drop for InitiationStatic {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.h.zeroize();
    }
}

/// First half of consuming an initiation (its mac1 checked): decrypt the
/// initiator's static public key with our static key.
pub fn open_initiation(id: &Identity, msg: &[u8]) -> Result<InitiationStatic, Error> {
    if wire::classify(msg) != Some(wire::Kind::Initiation) {
        return Err(Error::Malformed);
    }
    let (ck, h) = initial(&id.public);
    let e: [u8; 32] = msg[wire::I_EPHEMERAL..wire::I_EPHEMERAL + 32].try_into().expect("32");
    let ck = crypto::kdf1(&ck, &e);
    let h = crypto::hash(&[&h, &e]);
    let mut es = crypto::dh(&id.secret, &e).ok_or(Error::LowOrder)?;
    let (ck, mut k) = crypto::kdf2(&ck, &es);
    es.zeroize();
    let s = wire::I_STATIC;
    let mut public = [0u8; 32];
    public.copy_from_slice(&msg[s..s + 32]);
    let r = crypto::open(&k, 0, &h, &mut public, &msg[s + 32..s + 48]);
    k.zeroize();
    r.map_err(|_| Error::Decrypt)?;
    let h = crypto::hash(&[&h, &msg[s..s + 48]]);
    let t = wire::I_TIMESTAMP;
    Ok(InitiationStatic {
        remote_public: public,
        sender: wire::le32(msg, wire::I_SENDER),
        e_remote: e,
        ck,
        h,
        timestamp: msg[t..t + 28].try_into().expect("28"),
    })
}

impl InitiationStatic {
    /// The initiator's static public key: look up the peer with it.
    pub fn remote_public(&self) -> &[u8; 32] {
        &self.remote_public
    }

    /// Second half: decrypt the timestamp with the peer's static-static
    /// secret. The timestamp's freshness is the caller's check.
    pub fn open_timestamp(self, remote: &Remote) -> Result<Initiation, Error> {
        if !crypto::ct_eq(&self.remote_public, &remote.public) {
            return Err(Error::WrongPeer);
        }
        let ss = remote.ss.ok_or(Error::LowOrder)?;
        let (ck, mut k) = crypto::kdf2(&self.ck, &ss);
        let mut ts = [0u8; 12];
        ts.copy_from_slice(&self.timestamp[..12]);
        let r = crypto::open(&k, 0, &self.h, &mut ts, &self.timestamp[12..]);
        k.zeroize();
        r.map_err(|_| Error::Decrypt)?;
        let h = crypto::hash(&[&self.h, &self.timestamp]);
        Ok(Initiation {
            sender: self.sender,
            e_remote: self.e_remote,
            ck,
            h,
            timestamp: Tai64n(ts),
        })
    }
}

/// A fully verified initiation: the responder may answer it.
pub struct Initiation {
    sender: u32,
    e_remote: [u8; 32],
    ck: [u8; 32],
    h: [u8; 32],
    timestamp: Tai64n,
}

impl Drop for Initiation {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.h.zeroize();
    }
}

impl Initiation {
    pub fn timestamp(&self) -> Tai64n {
        self.timestamp
    }

    /// The initiator's index (the receiver of our response and transport
    /// messages).
    pub fn sender(&self) -> u32 {
        self.sender
    }
}

/// Write the response to `init` into `msg` and derive the session's keys;
/// we are the responder (the keys may be used for sending only once the
/// initiator's first transport message arrived: [`crate::Keyring`]).
pub fn respond(
    init: Initiation,
    remote: &Remote,
    cookie: &mut CookieState,
    local_index: u32,
    now: u64,
    rng: &mut impl Rng,
    msg: &mut [u8; RESPONSE_LEN],
) -> Result<Keypair, Error> {
    let mut eb = [0u8; 32];
    rng.fill(&mut eb);
    let e = StaticSecret::from(eb);
    eb.zeroize();
    let e_pub = crypto::public_of(&e);

    msg.fill(0);
    wire::put_type(msg, wire::RESPONSE);
    msg[wire::R_SENDER..wire::R_SENDER + 4].copy_from_slice(&local_index.to_le_bytes());
    msg[wire::R_RECEIVER..wire::R_RECEIVER + 4].copy_from_slice(&init.sender.to_le_bytes());
    msg[wire::R_EPHEMERAL..wire::R_EPHEMERAL + 32].copy_from_slice(&e_pub);
    let ck = crypto::kdf1(&init.ck, &e_pub);
    let h = crypto::hash(&[&init.h, &e_pub]);
    let mut ee = crypto::dh(&e, &init.e_remote).ok_or(Error::LowOrder)?;
    let ck = crypto::kdf1(&ck, &ee);
    ee.zeroize();
    let mut se = crypto::dh(&e, &remote.public).ok_or(Error::LowOrder)?;
    let ck = crypto::kdf1(&ck, &se);
    se.zeroize();
    let (mut ck, mut tau, mut k) = crypto::kdf3(&ck, &remote.psk);
    let mut h = crypto::hash(&[&h, &tau]);
    tau.zeroize();
    let tag = crypto::seal(&k, 0, &h, &mut []);
    k.zeroize();
    h.zeroize();
    msg[wire::R_EMPTY..wire::R_EMPTY + 16].copy_from_slice(&tag);
    cookie.stamp(&remote.mac1_key, msg, now);
    let (recv, send) = crypto::kdf2(&ck, &[]);
    ck.zeroize();
    Ok(Keypair::new(send, recv, local_index, init.sender, false, now))
}
