//! Replies to the LAN's NTP clients (RFC 5905 server mode, what RFC 4330
//! §5 asks of an SNTP server), from the disciplined [`Clock`].
//!
//! - Only client requests (mode 3, version 1–4) of at least 48 bytes get
//!   an answer, and it is 48 bytes: never larger than the request (no
//!   amplification); control (6) and private (7) modes are ignored.
//! - Stratum = the upstream's + 1, root delay = its root delay + our round
//!   trip to it, root dispersion = its root dispersion + our precision +
//!   15 ppm (RFC 5905 PHI) per second since the last sample. Clients use
//!   delay / 2 + dispersion as the bound on the error.
//! - [`MAX_AGE`] after the last sample: leap 3, stratum 16
//!   (unsynchronised), so clients go elsewhere. Before the first sync the
//!   caller does not answer at all, unless it holds the time from the
//!   battery-backed RTC ([`Source::from_rtc`]).

use crate::packet::{LEN, ns_to_short, unix_ns_to_ntp};
use crate::{Clock, Sample};
use core::net::IpAddr;
use md5::{Digest, Md5};

/// log2 of the clock's read precision in seconds (about 1 µs).
pub const PRECISION: i8 = -20;
const PRECISION_NS: u64 = 954;
/// Dispersion growth since the last sample (RFC 5905 PHI, 15 ppm).
pub const PHI_PPB: u64 = 15_000;
/// Without a sample for this long the server says it is unsynchronised.
pub const MAX_AGE: u64 = 24 * 3600 * 1_000_000_000;

/// Serving from the RTC: its error when last checked against SNTP (at
/// most the kernel's rewrite tolerance, plus the measurement), and the
/// drift assumed since (a watch crystal: ±20 ppm typical, 50 to be safe).
pub const RTC_CHECKED_NS: u64 = 101_000_000;
/// The same for a clock whose phase cannot be set (the apu4's): right to the
/// nearest second.
pub const RTC_COARSE_NS: u64 = 551_000_000;
pub const RTC_DRIFT_PPB: u64 = 50_000;
/// Beyond this root dispersion the RTC is not served (clients drop
/// servers past 1.5 s of root distance anyway): about 5 h at 50 ppm.
pub const RTC_MAX_DISPERSION: u64 = 1_000_000_000;

const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
const LEAP_UNSYNC: u8 = 3;

/// What the replies say about our time source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub leap: u8,
    pub stratum: u8,
    pub root_delay: u64,
    pub root_dispersion: u64,
    pub ref_id: [u8; 4],
    /// Unix ns of the last sample (the reference timestamp).
    pub reference: i64,
}

impl Source {
    /// From the last applied sample `s` of the upstream `ref_id`, at
    /// monotonic `now`.
    pub fn new(s: &Sample, clock: &Clock, ref_id: [u8; 4], now: u64) -> Self {
        let age = now.saturating_sub(s.at);
        let stratum = s.stratum.saturating_add(1);
        if age > MAX_AGE || stratum >= 16 || s.leap == LEAP_UNSYNC {
            return Source {
                leap: LEAP_UNSYNC,
                stratum: 16,
                root_delay: 0,
                root_dispersion: 0,
                ref_id: *b"INIT",
                reference: 0,
            };
        }
        let drift = (u128::from(age) * u128::from(PHI_PPB) / 1_000_000_000) as u64;
        Source {
            leap: s.leap,
            stratum,
            root_delay: s.root_delay.saturating_add(s.delay),
            root_dispersion: s.root_dispersion.saturating_add(PRECISION_NS).saturating_add(drift),
            ref_id,
            reference: clock.unix_at(s.at),
        }
    }
}

impl Source {
    /// Holding the time from the RTC (no SNTP since boot): last found
    /// right at Unix ns `checked` against a stratum `stratum` source, only to
    /// the nearest second if `coarse`; Unix ns `now` by the RTC. Stratum + 2 (the RTC is one more hop),
    /// reference ID `LOCL`. `None` once the dispersion passes
    /// [`RTC_MAX_DISPERSION`], or if `now` is before `checked` (the RTC
    /// was reset).
    pub fn from_rtc(checked: i64, stratum: u8, coarse: bool, now: i64) -> Option<Self> {
        let age = u64::try_from(now.checked_sub(checked)?).ok()?;
        let disp = if coarse { RTC_COARSE_NS } else { RTC_CHECKED_NS } + (u128::from(age) * u128::from(RTC_DRIFT_PPB) / 1_000_000_000) as u64;
        let stratum = stratum.saturating_add(2);
        (disp <= RTC_MAX_DISPERSION && stratum < 16).then_some(Source {
            leap: 0,
            stratum,
            root_delay: 0,
            root_dispersion: disp,
            ref_id: *b"LOCL",
            reference: checked,
        })
    }
}

/// The reference ID for an upstream server (RFC 5905 §7.3): its IPv4
/// address, or the first 4 bytes of the MD5 of its IPv6 address.
pub fn ref_id(addr: IpAddr) -> [u8; 4] {
    match addr {
        IpAddr::V4(a) => a.octets(),
        IpAddr::V6(a) => {
            let h = Md5::digest(a.octets());
            [h[0], h[1], h[2], h[3]]
        }
    }
}

/// The reply to `req`, received at Unix ns `rx` and sent at `tx`, if it
/// is a client request.
pub fn answer(req: &[u8], src: &Source, rx: i64, tx: i64) -> Option<[u8; LEN]> {
    if req.len() < LEN {
        return None;
    }
    let version = (req[0] >> 3) & 7;
    if req[0] & 7 != MODE_CLIENT || !(1..=4).contains(&version) {
        return None;
    }
    let mut p = [0u8; LEN];
    p[0] = (src.leap << 6) | (version << 3) | MODE_SERVER;
    p[1] = src.stratum;
    p[2] = req[2]; // the client's poll interval
    p[3] = PRECISION as u8;
    p[4..8].copy_from_slice(&ns_to_short(src.root_delay).to_be_bytes());
    p[8..12].copy_from_slice(&ns_to_short(src.root_dispersion).to_be_bytes());
    p[12..16].copy_from_slice(&src.ref_id);
    if src.reference != 0 {
        p[16..24].copy_from_slice(&unix_ns_to_ntp(src.reference).to_be_bytes());
    }
    p[24..32].copy_from_slice(&req[40..48]);
    p[32..40].copy_from_slice(&unix_ns_to_ntp(rx).to_be_bytes());
    p[40..48].copy_from_slice(&unix_ns_to_ntp(tx).to_be_bytes());
    Some(p)
}
