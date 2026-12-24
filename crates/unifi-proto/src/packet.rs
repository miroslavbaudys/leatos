//! The inform packet, the same both ways:
//!
//! ```text
//!  0  "TNBU"            16  IV (16 bytes, also the GCM nonce)
//!  4  packet version 0  32  data version 1
//!  8  device MAC        36  payload length (GCM: tag included)
//! 14  flags             40  payload
//! ```
//!
//! The payload is JSON, compressed (zlib; a USW Flex: Snappy), then encrypted: AES-128-CBC with
//! PKCS#7 padding before adoption, AES-128-GCM after it, with the 40 header
//! bytes as additional data and the tag at the end. CBC has no
//! authentication: a changed packet can decrypt to other data.

use aes::Aes128;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::consts::U16;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::AesGcm;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::{Mac, snappy};

/// Header bytes before the payload.
pub const HEADER: usize = 40;
/// Longest packet read. A report with 50 ports and their devices is some
/// tens of KiB, compressed far less.
pub const MAX_PACKET: usize = 128 * 1024;
/// Longest report after decompression.
pub const MAX_JSON: usize = 512 * 1024;

const MAGIC: [u8; 4] = *b"TNBU";
const DATA_VERSION: u32 = 1;
const ENCRYPTED: u16 = 1;
const ZLIB: u16 = 2;
const SNAPPY: u16 = 4;
const GCM: u16 = 8;

type Gcm = AesGcm<Aes128, U16>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not an inform packet, or a damaged one.
    Malformed,
    /// Longer than [`MAX_PACKET`], or [`MAX_JSON`] once decompressed.
    TooLarge,
    /// Not encrypted: refused, as by the UniFi controller.
    Plaintext,
    /// The key does not fit (or, with GCM, the packet was changed).
    Key,
}

/// A device's key. `Debug` does not show it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key([u8; 16]);

impl Key {
    /// The key of every device in factory state, MD5 of `ubnt`: public.
    pub const FACTORY: Key = Key([
        0xba, 0x86, 0xf2, 0xbb, 0xe1, 0x07, 0xc7, 0xc5, 0x7e, 0xb5, 0xf2, 0x69, 0x07, 0x75, 0xc7, 0x12,
    ]);

    /// A key from 16 random bytes.
    pub fn new(random: [u8; 16]) -> Key {
        Key(random)
    }

    /// Secret, unless it is [`Key::FACTORY`].
    pub fn bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// 32 hex digits.
    pub fn from_hex(s: &str) -> Option<Key> {
        let s = s.as_bytes();
        if s.len() != 32 {
            return None;
        }
        let digit = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
        let mut k = [0; 16];
        for (b, [hi, lo]) in k.iter_mut().zip(s.as_chunks::<2>().0) {
            *b = digit(*hi)? << 4 | digit(*lo)?;
        }
        Some(Key(k))
    }

    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let digit = |n: u8| char::from(DIGITS[usize::from(n)]);
        self.0.iter().flat_map(|b| [digit(b >> 4), digit(b & 15)]).collect()
    }

    pub fn is_factory(&self) -> bool {
        *self == Key::FACTORY
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.is_factory() { "Key(factory)" } else { "Key(..)" })
    }
}

/// A received packet, not decrypted yet.
#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    header: &'a [u8; HEADER],
    payload: &'a [u8],
    mac: Mac,
    flags: u16,
}

impl<'a> Packet<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Packet<'a>, Error> {
        if b.len() > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        let (header, payload) = b.split_first_chunk::<HEADER>().ok_or(Error::Malformed)?;
        let u32_at = |i: usize| u32::from_be_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
        if header[..4] != MAGIC || u32_at(32) != DATA_VERSION || u32_at(36) as usize != payload.len() {
            return Err(Error::Malformed);
        }
        let mac = [header[8], header[9], header[10], header[11], header[12], header[13]];
        Ok(Packet { header, payload, mac, flags: u16::from_be_bytes([header[14], header[15]]) })
    }

    /// The device named in the header: which key to try. Proven only by
    /// [`Packet::open`] with a key of its own, and GCM.
    pub fn mac(&self) -> Mac {
        self.mac
    }

    /// Whether the packet is authenticated (GCM), not only encrypted.
    pub fn is_gcm(&self) -> bool {
        self.flags & GCM != 0
    }

    /// Decrypts and decompresses: the JSON text.
    pub fn open(&self, key: &Key) -> Result<Vec<u8>, Error> {
        if self.flags & ENCRYPTED == 0 {
            return Err(Error::Plaintext);
        }
        let iv = iv(self.header);
        let data = if self.is_gcm() {
            Gcm::new(&key.0.into())
                .decrypt(&iv.into(), Payload { msg: self.payload, aad: self.header })
                .map_err(|_| Error::Key)?
        } else {
            cbc::Decryptor::<Aes128>::new(&key.0.into(), &iv.into())
                .decrypt_padded_vec::<Pkcs7>(self.payload)
                .map_err(|_| Error::Key)?
        };
        if self.flags & SNAPPY != 0 {
            return snappy::decompress(&data, MAX_JSON).map_err(|e| match e {
                Error::Malformed if !self.is_gcm() => Error::Key,
                e => e,
            });
        }
        if self.flags & ZLIB == 0 {
            return Ok(data);
        }
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&data, MAX_JSON).map_err(|e| match e.status {
            miniz_oxide::inflate::TINFLStatus::HasMoreOutput => Error::TooLarge,
            // One wrong CBC key in 256 leaves padding that looks right.
            _ if !self.is_gcm() => Error::Key,
            _ => Error::Malformed,
        })
    }

    /// The reply to this packet: `json` with `key` (the one that opened it)
    /// and the packet's cipher, not compressed, as the UniFi controller
    /// does. `iv`: 16 random bytes, new for every reply.
    pub fn answer(&self, key: &Key, iv: [u8; 16], json: &[u8]) -> Vec<u8> {
        seal(self.mac, key, self.is_gcm(), iv, json)
    }
}

fn iv(header: &[u8; HEADER]) -> [u8; 16] {
    let mut iv = [0; 16];
    iv.copy_from_slice(&header[16..32]);
    iv
}

/// An encrypted packet with `json` for (or, in tests and tools, from)
/// `mac`. `iv` must never repeat for a key.
pub fn seal(mac: Mac, key: &Key, gcm: bool, iv: [u8; 16], json: &[u8]) -> Vec<u8> {
    seal_raw(mac, key, if gcm { ENCRYPTED | GCM } else { ENCRYPTED }, iv, json)
}

/// As a device sends its report: compressed.
pub fn seal_report(mac: Mac, key: &Key, gcm: bool, iv: [u8; 16], json: &[u8]) -> Vec<u8> {
    let data = miniz_oxide::deflate::compress_to_vec_zlib(json, 6);
    seal_raw(mac, key, ENCRYPTED | ZLIB | if gcm { GCM } else { 0 }, iv, &data)
}

/// The same, as a USW Flex sends it.
pub fn seal_report_snappy(mac: Mac, key: &Key, gcm: bool, iv: [u8; 16], json: &[u8]) -> Vec<u8> {
    seal_raw(mac, key, ENCRYPTED | SNAPPY | if gcm { GCM } else { 0 }, iv, &snappy::compress(json))
}

fn seal_raw(mac: Mac, key: &Key, flags: u16, iv: [u8; 16], data: &[u8]) -> Vec<u8> {
    // GCM: a 16-byte tag; CBC: 1 to 16 bytes of padding.
    let len = if flags & GCM != 0 { data.len() + 16 } else { (data.len() / 16 + 1) * 16 };
    let mut out = Vec::with_capacity(HEADER + len);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&mac);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&DATA_VERSION.to_be_bytes());
    out.extend_from_slice(&(len as u32).to_be_bytes());
    let sealed = if flags & GCM != 0 {
        // Fails only for more than 64 GiB.
        Gcm::new(&key.0.into())
            .encrypt(&iv.into(), Payload { msg: data, aad: &out })
            .expect("a message far below GCM's limit")
    } else {
        cbc::Encryptor::<Aes128>::new(&key.0.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(data)
    };
    out.extend_from_slice(&sealed);
    out
}
