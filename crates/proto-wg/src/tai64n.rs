//! TAI64N timestamps (12 bytes, big-endian: 2^62 + 10 + seconds, then
//! nanoseconds), the initiation's replay protection. Byte order equals
//! time order, so comparing the bytes compares the times.

/// Granularity of the nanoseconds sent (Linux: 2^24 ns ≈ 16.8 ms, the
/// power of two below 1 s / 50 initiations), so the timestamp does not
/// leak precise timing.
pub const WHITENING_NS: u32 = 1 << 24;

/// A TAI64N label. `Ord` follows time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tai64n(pub [u8; 12]);

impl Tai64n {
    /// From wall-clock Unix time (whitened, as Linux sends it). The 10 s
    /// offset is what Linux and wireguard-go add (TAI − UTC in 1972).
    pub fn from_unix(secs: u64, nanos: u32) -> Self {
        let mut b = [0u8; 12];
        b[..8].copy_from_slice(&(0x4000_0000_0000_000a_u64 + secs).to_be_bytes());
        let nanos = nanos.min(999_999_999) / WHITENING_NS * WHITENING_NS;
        b[8..].copy_from_slice(&nanos.to_be_bytes());
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }
}
