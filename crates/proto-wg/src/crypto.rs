//! The WireGuard primitives (whitepaper §5.4): HASH = BLAKE2s-256, MAC =
//! keyed BLAKE2s-128, HMAC-BLAKE2s, the HKDF-style KDF, ChaCha20-Poly1305
//! with a 64-bit counter nonce, XChaCha20-Poly1305 (cookies) and X25519.
//! All constant-time code is in the RustCrypto / dalek crates.

use blake2::digest::consts::U16;
use blake2::digest::{Digest, Mac};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::{Nonce, Tag};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub(crate) const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub(crate) const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub(crate) const LABEL_MAC1: &[u8] = b"mac1----";
pub(crate) const LABEL_COOKIE: &[u8] = b"cookie--";

/// HASH(parts concatenated).
pub(crate) fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// MAC(key, parts concatenated): keyed BLAKE2s with a 16-byte output.
/// `key` is 16 (a cookie) or 32 bytes.
pub(crate) fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(key).expect("MAC key of 1..=32 bytes");
    for p in parts {
        Mac::update(&mut m, p);
    }
    m.finalize().into_bytes().into()
}

/// HMAC-BLAKE2s (RFC 2104, 64-byte block); keys here are 32 bytes.
pub(crate) fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut h = Blake2s256::new();
    Digest::update(&mut h, ipad);
    for p in parts {
        Digest::update(&mut h, p);
    }
    let mut inner: [u8; 32] = h.finalize().into();
    let mut h = Blake2s256::new();
    Digest::update(&mut h, opad);
    Digest::update(&mut h, inner);
    let out = h.finalize().into();
    ipad.zeroize();
    opad.zeroize();
    inner.zeroize();
    out
}

/// KDF1 (whitepaper §5.4): τ0 = HMAC(key, input), τ1 = HMAC(τ0, 0x1).
pub(crate) fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut t0 = hmac(key, &[input]);
    let t1 = hmac(&t0, &[&[1]]);
    t0.zeroize();
    t1
}

/// KDF2: (τ1, τ2), τ2 = HMAC(τ0, τ1 ‖ 0x2).
pub(crate) fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut t0 = hmac(key, &[input]);
    let t1 = hmac(&t0, &[&[1]]);
    let t2 = hmac(&t0, &[&t1, &[2]]);
    t0.zeroize();
    (t1, t2)
}

/// KDF3: (τ1, τ2, τ3), τ3 = HMAC(τ0, τ2 ‖ 0x3).
pub(crate) fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut t0 = hmac(key, &[input]);
    let t1 = hmac(&t0, &[&[1]]);
    let t2 = hmac(&t0, &[&t1, &[2]]);
    let t3 = hmac(&t0, &[&t2, &[3]]);
    t0.zeroize();
    (t1, t2, t3)
}

/// The 96-bit nonce: 32 zero bits, then the counter little-endian.
fn nonce(counter: u64) -> Nonce<ChaCha20Poly1305> {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::<ChaCha20Poly1305>::from(n)
}

/// AEAD(key, counter, data, aad) in place; returns the tag.
pub(crate) fn seal(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let c = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    c.encrypt_inout_detached(&nonce(counter), aad, data.into()).expect("message within the AEAD limit").into()
}

/// Open in place; `Err` (and `data` unusable) when the tag does not match.
pub(crate) fn open(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8], tag: &[u8]) -> Result<(), ()> {
    let c = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let tag = Tag::<ChaCha20Poly1305>::try_from(tag).map_err(|_| ())?;
    c.decrypt_inout_detached(&nonce(counter), aad, data.into(), &tag).map_err(|_| ())
}

/// XAEAD(key, nonce, data, aad) in place (cookie replies); returns the tag.
pub(crate) fn xseal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let c = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let n = Nonce::<XChaCha20Poly1305>::from(*nonce);
    c.encrypt_inout_detached(&n, aad, data.into()).expect("message within the AEAD limit").into()
}

pub(crate) fn xopen(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], data: &mut [u8], tag: &[u8]) -> Result<(), ()> {
    let c = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let n = Nonce::<XChaCha20Poly1305>::from(*nonce);
    let tag = Tag::<XChaCha20Poly1305>::try_from(tag).map_err(|_| ())?;
    c.decrypt_inout_detached(&n, aad, data.into(), &tag).map_err(|_| ())
}

/// X25519; `None` for an all-zero result (a low-order point, RFC 7748
/// §6.1), which WireGuard rejects.
pub(crate) fn dh(secret: &StaticSecret, public: &[u8; 32]) -> Option<[u8; 32]> {
    let s = secret.diffie_hellman(&PublicKey::from(*public));
    s.was_contributory().then(|| s.to_bytes())
}

/// The public key of a private key (clamped as X25519 does).
pub(crate) fn public_of(secret: &StaticSecret) -> [u8; 32] {
    PublicKey::from(secret).to_bytes()
}

/// Constant-time equality.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
