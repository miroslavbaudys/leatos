//! Message formats (whitepaper §5.4). All integers little-endian. The
//! first four bytes are the type as a 32-bit word: the three reserved
//! bytes must be zero (Linux compares the whole word).

/// Handshake initiation: type, sender, ephemeral, static (+tag),
/// timestamp (+tag), mac1, mac2.
pub const INITIATION: u8 = 1;
/// Handshake response: type, sender, receiver, ephemeral, empty (+tag),
/// mac1, mac2.
pub const RESPONSE: u8 = 2;
/// Cookie reply: type, receiver, nonce, cookie (+tag).
pub const COOKIE_REPLY: u8 = 3;
/// Transport data: type, receiver, counter, packet (+tag).
pub const TRANSPORT: u8 = 4;

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
/// Type, receiver and counter in front of the encrypted packet.
pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
/// Header + tag: a keepalive is exactly this long.
pub const TRANSPORT_OVERHEAD: usize = TRANSPORT_HEADER_LEN + TAG_LEN;
/// Plaintext is zero-padded to a multiple of this (below the MTU).
pub const PADDING: usize = 16;
/// WireGuard + UDP + IPv4 in front of and behind an inner packet.
pub const OVERHEAD_IPV4: usize = TRANSPORT_OVERHEAD + 8 + 20;
/// The same with an IPv6 outer header.
pub const OVERHEAD_IPV6: usize = TRANSPORT_OVERHEAD + 8 + 40;

// Field offsets.
pub(crate) const I_SENDER: usize = 4;
pub(crate) const I_EPHEMERAL: usize = 8;
pub(crate) const I_STATIC: usize = 40; // 32 + 16
pub(crate) const I_TIMESTAMP: usize = 88; // 12 + 16
pub(crate) const R_SENDER: usize = 4;
pub(crate) const R_RECEIVER: usize = 8;
pub(crate) const R_EPHEMERAL: usize = 12;
pub(crate) const R_EMPTY: usize = 44; // 16
pub(crate) const C_RECEIVER: usize = 4;
pub(crate) const C_NONCE: usize = 8; // 24
pub(crate) const C_COOKIE: usize = 32; // 16 + 16
pub(crate) const T_RECEIVER: usize = 4;
pub(crate) const T_COUNTER: usize = 8;

/// What a datagram to the listen port is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Initiation,
    Response,
    CookieReply,
    Transport,
}

/// Classify by type word and length; `None` = not a WireGuard message
/// (drop, `wg-bad`). Cheap enough for the datapath.
pub fn classify(msg: &[u8]) -> Option<Kind> {
    if msg.len() < 4 {
        return None;
    }
    let word = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
    match (word, msg.len()) {
        (1, INITIATION_LEN) => Some(Kind::Initiation),
        (2, RESPONSE_LEN) => Some(Kind::Response),
        (3, COOKIE_REPLY_LEN) => Some(Kind::CookieReply),
        (4, n) if n >= TRANSPORT_OVERHEAD => Some(Kind::Transport),
        _ => None,
    }
}

/// The receiver index of a response, cookie reply or transport message
/// (our local index: which session or handshake it is for).
pub fn receiver(msg: &[u8]) -> Option<u32> {
    let at = match classify(msg)? {
        Kind::Initiation => return None,
        Kind::Response => R_RECEIVER,
        Kind::CookieReply => C_RECEIVER,
        Kind::Transport => T_RECEIVER,
    };
    Some(le32(msg, at))
}

/// The sender index of an initiation or response (the remote's index).
pub fn sender(msg: &[u8]) -> Option<u32> {
    match classify(msg)? {
        Kind::Initiation => Some(le32(msg, I_SENDER)),
        Kind::Response => Some(le32(msg, R_SENDER)),
        _ => None,
    }
}

/// Plaintext length after padding (Linux `calculate_skb_padding`): up
/// to a multiple of 16, never past the tunnel MTU.
pub fn padded_len(len: usize, mtu: usize) -> usize {
    if len >= mtu {
        return len;
    }
    len.next_multiple_of(PADDING).min(mtu)
}

pub(crate) fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

pub(crate) fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

pub(crate) fn put_type(b: &mut [u8], t: u8) {
    b[..4].copy_from_slice(&[t, 0, 0, 0]);
}
