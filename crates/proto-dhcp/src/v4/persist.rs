//! Lease snapshots for the store's `leases` area (docs/config-and-storage.md):
//! the bound leases of every network, so a router restart does not forget
//! who holds which address.
//!
//! Format (version [`FORMAT`], all integers big-endian):
//! `u8 networks`, then per network `u8 name length, name, u16 leases`, then
//! per lease `mac[6], ipv4[4], u8 hostname length (0 = none), hostname`.
//!
//! Version [`FORMAT_V2`]: the same, then `u8 1, prefix[16], u8 length`
//! (the WAN's last delegated IPv6 prefix, asked for again after a
//! restart) or `u8 0`. A kernel that reads only version 1 takes the other
//! slot's older record.
//!
//! Version [`FORMAT_V3`]: version 2, then `u8 1, i64 unix seconds, u8
//! stratum` (the last time the battery-backed RTC was found within
//! tolerance of the SNTP-synced clock, and the upstream's stratum then:
//! [`RtcMark`], so the next boot may take the time from the RTC before
//! SNTP, `wallclock::RtcSync`) or `u8 0`. Not lease data, but this is the
//! only record written now and then (the store's layout is fixed); a
//! kernel that reads up to version 2 takes the other slot's older record.
//!
//! Version [`FORMAT_V4`]: version 3, then `u16 count` and per entry `u16
//! index, u32 seconds`: leases (by their place in the record) given for
//! longer than the config's lease time now, which was shortened since.
//! Written only while there are any ([`encode_record`]), so that a kernel
//! that reads up to version 3 can nearly always take the newest record.
//!
//! No expiry is stored: [`super::server::Server::restore`] gives every
//! restored lease a full lease time again (its own, if longer). A client's
//! lease never outlives its last renewal plus the lease time, so the router
//! may hold an address too long, never too short, and renewals need not be
//! saved: only changes to the set of (network, MAC, address, hostname).

use super::server::Mac;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

/// Version of the payload, for the store record header.
pub const FORMAT: u32 = 1;
/// With the WAN's last delegated prefix ([`encode_v2`]).
pub const FORMAT_V2: u32 = 2;
/// And the RTC's last check against SNTP ([`encode_v3`]).
pub const FORMAT_V3: u32 = 3;

/// And lease times longer than the config's ([`encode_record`]).
pub const FORMAT_V4: u32 = 4;

/// When the RTC was last found right (Unix seconds), and the stratum of
/// the SNTP source it was checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcMark {
    pub verified: i64,
    pub stratum: u8,
    /// Right to the nearest second only (a clock whose phase cannot be set).
    /// In the record a bit of the stratum: a kernel from before 2026-12-30
    /// then finds the stratum too high to serve that time.
    pub coarse: bool,
}

const COARSE: u8 = 0x40;

/// Upper bounds, so a damaged record cannot ask for much memory.
pub const MAX_NETWORKS: usize = 64;
pub const MAX_LEASES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Saved {
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    /// The lease time the client was given, if longer than the config's.
    pub secs: Option<u32>,
}

/// One network's leases, by the network's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub name: String,
    pub leases: Vec<Saved>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TooMany,
    BadText,
    TrailingBytes,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated",
            Error::TooMany => "too many entries",
            Error::BadText => "a name is not UTF-8",
            Error::TrailingBytes => "bytes after the last lease",
        })
    }
}

fn put_text(out: &mut Vec<u8>, s: &str) {
    // Names and hostnames are at most 63 bytes (labels); cut defensively.
    let b = &s.as_bytes()[..s.len().min(255)];
    out.push(b.len() as u8);
    out.extend_from_slice(b);
}

/// How many leases of each network a record keeps: all of them up to
/// [`MAX_LEASES`] in total, else the largest networks give way, so that a
/// full pool does not cost a small network its leases.
pub fn kept(nets: &[Network]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..nets.len().min(MAX_NETWORKS)).collect();
    order.sort_by_key(|&i| nets[i].leases.len());
    let mut out = alloc::vec![0; order.len()];
    let mut budget = MAX_LEASES;
    for (done, &i) in order.iter().enumerate() {
        out[i] = nets[i].leases.len().min(budget / (order.len() - done));
        budget -= out[i];
    }
    out
}

/// Encode a snapshot. Networks beyond [`MAX_NETWORKS`] and leases beyond
/// [`kept`] are left out.
pub fn encode(nets: &[Network]) -> Vec<u8> {
    let nets = &nets[..nets.len().min(MAX_NETWORKS)];
    let mut out = Vec::new();
    out.push(nets.len() as u8);
    for (n, keep) in nets.iter().zip(kept(nets)) {
        put_text(&mut out, &n.name);
        let leases = &n.leases[..keep];
        out.extend_from_slice(&(leases.len() as u16).to_be_bytes());
        for l in leases {
            out.extend_from_slice(&l.mac);
            out.extend_from_slice(&l.ip.octets());
            put_text(&mut out, l.hostname.as_deref().unwrap_or(""));
        }
    }
    out
}

/// The record to store and its version: [`encode_v3`], with the longer
/// lease times ([`Saved::secs`]) only if there are any.
pub fn encode_record(nets: &[Network], prefix: Option<(Ipv6Addr, u8)>, rtc: Option<RtcMark>) -> (u32, Vec<u8>) {
    let mut out = encode_v3(nets, prefix, rtc);
    let leases = nets.iter().zip(kept(nets)).flat_map(|(n, keep)| &n.leases[..keep]);
    let times: Vec<(u16, u32)> = leases.enumerate().filter_map(|(i, l)| Some((i as u16, l.secs?))).collect();
    if times.is_empty() {
        return (FORMAT_V3, out);
    }
    out.extend_from_slice(&(times.len() as u16).to_be_bytes());
    for (i, secs) in times {
        out.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&secs.to_be_bytes());
    }
    (FORMAT_V4, out)
}

/// Version 4's lease times into the leases they belong to.
fn times(r: &mut Reader<'_>, nets: &mut [Network]) -> Result<(), Error> {
    let mut leases: Vec<&mut Saved> = nets.iter_mut().flat_map(|n| &mut n.leases).collect();
    let b = r.take(2)?;
    for _ in 0..u16::from_be_bytes([b[0], b[1]]) {
        let b = r.take(6)?;
        let l = leases.get_mut(usize::from(u16::from_be_bytes([b[0], b[1]]))).ok_or(Error::TooMany)?;
        l.secs = Some(u32::from_be_bytes([b[2], b[3], b[4], b[5]]));
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn text(&mut self) -> Result<String, Error> {
        let n = self.u8()? as usize;
        core::str::from_utf8(self.take(n)?)
            .map(String::from)
            .map_err(|_| Error::BadText)
    }
}

/// [`encode`] plus the WAN's last delegated prefix (version [`FORMAT_V2`]).
pub fn encode_v2(nets: &[Network], prefix: Option<(Ipv6Addr, u8)>) -> Vec<u8> {
    let mut out = encode(nets);
    match prefix {
        Some((p, l)) => {
            out.push(1);
            out.extend_from_slice(&p.octets());
            out.push(l.min(128));
        }
        None => out.push(0),
    }
    out
}

/// A record's leases and the WAN's last delegated prefix ([`decode_version`]).
pub type Decoded = (Vec<Network>, Option<(Ipv6Addr, u8)>);

/// [`encode_v2`] plus the RTC's last check (version [`FORMAT_V3`]).
pub fn encode_v3(nets: &[Network], prefix: Option<(Ipv6Addr, u8)>, rtc: Option<RtcMark>) -> Vec<u8> {
    let mut out = encode_v2(nets, prefix);
    match rtc {
        Some(m) => {
            out.push(1);
            out.extend_from_slice(&m.verified.to_be_bytes());
            out.push((m.stratum & !COARSE) | if m.coarse { COARSE } else { 0 });
        }
        None => out.push(0),
    }
    out
}

/// Decode a record of schema `version` (1 to 4): the leases, from
/// version 2 the last delegated prefix, from version 3 the RTC's mark.
pub fn decode_record(version: u32, data: &[u8]) -> Result<(Decoded, Option<RtcMark>), Error> {
    if version < FORMAT_V2 {
        return decode(data).map(|n| ((n, None), None));
    }
    let mut r = Reader(data);
    let mut decoded = v2_body(&mut r)?;
    let mark = if version >= FORMAT_V3 {
        match r.u8()? {
            0 => None,
            _ => {
                let mut b = [0u8; 8];
                b.copy_from_slice(r.take(8)?);
                let st = r.u8()?;
                Some(RtcMark { verified: i64::from_be_bytes(b), stratum: st & !COARSE, coarse: st & COARSE != 0 })
            }
        }
    } else {
        None
    };
    if version >= FORMAT_V4 {
        times(&mut r, &mut decoded.0)?;
    }
    if !r.0.is_empty() {
        return Err(Error::TrailingBytes);
    }
    Ok((decoded, mark))
}

/// Decode a record of schema `version` (1 to 4): the leases and, from
/// version 2, the last delegated prefix.
pub fn decode_version(version: u32, data: &[u8]) -> Result<Decoded, Error> {
    decode_record(version, data).map(|(d, _)| d)
}

/// The leases and the prefix of a version 2 (or later) record.
fn v2_body(r: &mut Reader<'_>) -> Result<Decoded, Error> {
    let nets = networks(r)?;
    let prefix = match r.u8()? {
        0 => None,
        _ => {
            let mut a = [0u8; 16];
            a.copy_from_slice(r.take(16)?);
            let l = r.u8()?;
            (l <= 128).then_some((Ipv6Addr::from(a), l))
        }
    };
    Ok((nets, prefix))
}

/// Decode a snapshot written by [`encode`].
pub fn decode(data: &[u8]) -> Result<Vec<Network>, Error> {
    let mut r = Reader(data);
    let nets = networks(&mut r)?;
    if !r.0.is_empty() {
        return Err(Error::TrailingBytes);
    }
    Ok(nets)
}

fn networks(r: &mut Reader<'_>) -> Result<Vec<Network>, Error> {
    let count = r.u8()? as usize;
    if count > MAX_NETWORKS {
        return Err(Error::TooMany);
    }
    let mut total = 0;
    let mut nets = Vec::with_capacity(count);
    for _ in 0..count {
        let name = r.text()?;
        let b = r.take(2)?;
        let n = u16::from_be_bytes([b[0], b[1]]) as usize;
        total += n;
        if total > MAX_LEASES {
            return Err(Error::TooMany);
        }
        let mut leases = Vec::with_capacity(n);
        for _ in 0..n {
            let mut mac = [0; 6];
            mac.copy_from_slice(r.take(6)?);
            let o = r.take(4)?;
            let ip = Ipv4Addr::new(o[0], o[1], o[2], o[3]);
            let h = r.text()?;
            leases.push(Saved {
                mac,
                ip,
                hostname: (!h.is_empty()).then_some(h),
                secs: None,
            });
        }
        nets.push(Network { name, leases });
    }
    Ok(nets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> Vec<Network> {
        vec![
            Network {
                name: "lan".into(),
                leases: vec![
                    Saved { mac: [0x52, 0x54, 0, 0, 0, 0x10], ip: Ipv4Addr::new(192, 168, 1, 100), hostname: Some("laptop".into()) , secs: None},
                    Saved { mac: [0x52, 0x54, 0, 0, 0, 0x11], ip: Ipv4Addr::new(192, 168, 1, 101), hostname: None , secs: None},
                ],
            },
            Network { name: "iot".into(), leases: vec![] },
        ]
    }

    #[test]
    fn round_trip() {
        let s = sample();
        assert_eq!(decode(&encode(&s)).unwrap(), s);
        assert_eq!(decode(&encode(&[])).unwrap(), []);
    }

    #[test]
    fn damaged_records_are_refused() {
        let b = encode(&sample());
        for n in 0..b.len() {
            assert_eq!(decode(&b[..n]), Err(Error::Truncated), "cut at {n}");
        }
        let mut long = b.clone();
        long.push(0);
        assert_eq!(decode(&long), Err(Error::TrailingBytes));
        assert_eq!(decode(&[MAX_NETWORKS as u8 + 1]), Err(Error::TooMany));
        // One network claiming more leases than allowed.
        let mut many = vec![1, 1, b'x'];
        many.extend_from_slice(&(MAX_LEASES as u16 + 1).to_be_bytes());
        assert_eq!(decode(&many), Err(Error::TooMany));
        let bad_utf8 = [1, 1, 0xff, 0, 0];
        assert_eq!(decode(&bad_utf8), Err(Error::BadText));
        // Every byte flipped: never a panic.
        for i in 0..b.len() {
            let mut x = b.clone();
            x[i] ^= 0xa5;
            let _ = decode(&x);
        }
    }

    #[test]
    fn encode_keeps_within_bounds() {
        let lease = Saved { mac: [2, 0, 0, 0, 0, 1], ip: Ipv4Addr::new(10, 0, 0, 2), hostname: None , secs: None};
        let big = vec![Network { name: "a".into(), leases: vec![lease; MAX_LEASES + 5] }; 2];
        let d = decode(&encode(&big)).unwrap();
        assert_eq!(d.iter().map(|n| n.leases.len()).sum::<usize>(), MAX_LEASES);
    }

    #[test]
    fn v4_carries_longer_lease_times() {
        let mut nets = sample();
        assert_eq!(encode_record(&nets, None, None), (FORMAT_V3, encode_v3(&nets, None, None)), "none: as before");
        nets[0].leases[1].secs = Some(43_200);
        let other = Saved { secs: Some(7200), ..nets[0].leases[0].clone() };
        nets[1].leases.push(other);
        let m = RtcMark { verified: 5, stratum: 2, coarse: false };
        let (v, b) = encode_record(&nets, None, Some(m));
        assert_eq!(v, FORMAT_V4);
        assert_eq!(decode_record(v, &b), Ok(((nets.clone(), None), Some(m))));
        assert_eq!(decode_record(FORMAT_V3, &b), Err(Error::TrailingBytes));
        for n in 0..b.len() {
            assert!(decode_record(FORMAT_V4, &b[..n]).is_err(), "cut at {n}");
        }
        let mut beyond = b.clone();
        let at = b.len() - 6;
        beyond[at..at + 2].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(decode_record(FORMAT_V4, &beyond), Err(Error::TooMany), "a lease the record does not have");
    }

    #[test]
    fn a_large_network_does_not_push_out_the_small_ones() {
        let lease = |i: usize| Saved { mac: [2, 0, 0, 0, (i >> 8) as u8, i as u8], ..sample()[0].leases[1].clone() };
        let net = |name: &str, n: usize| Network { name: name.into(), leases: (0..n).map(lease).collect() };
        let kept = |nets: &[Network]| decode(&encode(nets)).unwrap().iter().map(|n| n.leases.len()).collect::<Vec<_>>();
        assert_eq!(kept(&[net("lan", MAX_LEASES), net("guest", 50)]), [MAX_LEASES - 50, 50]);
        assert_eq!(kept(&[net("a", 3000), net("b", 10), net("c", 3000)]), [2043, 10, 2043]);
        assert_eq!(kept(&[net("a", 4000), net("b", 96)]), [4000, 96], "all fit");
    }

    #[test]
    fn v2_keeps_the_wan_prefix() {
        let nets = vec![Network { name: "lan".into(), leases: vec![Saved { mac: [2, 0, 0, 0, 0, 9], ip: Ipv4Addr::new(192, 168, 1, 9), hostname: None , secs: None}] }];
        let p: Ipv6Addr = "2a03:ab00:1000:910::".parse().unwrap();
        let b = encode_v2(&nets, Some((p, 60)));
        assert_eq!(decode_version(FORMAT_V2, &b), Ok((nets.clone(), Some((p, 60)))));
        assert_eq!(decode(&b), Err(Error::TrailingBytes), "not a version 1 record");
        let b = encode_v2(&nets, None);
        assert_eq!(decode_version(FORMAT_V2, &b), Ok((nets.clone(), None)));
        assert_eq!(decode_version(FORMAT, &encode(&nets)), Ok((nets.clone(), None)));
        for n in 0..b.len() {
            assert!(decode_version(FORMAT_V2, &b[..n]).is_err(), "cut at {n}");
        }
    }

    #[test]
    fn v3_carries_the_rtc_mark() {
        let nets = vec![Network { name: "lan".into(), leases: vec![] }];
        let p = Some(("2001:db8:5::".parse().unwrap(), 60));
        let m = RtcMark { verified: 1_794_916_800, stratum: 2, coarse: true };
        let b = encode_v3(&nets, p, Some(m));
        assert_eq!(decode_record(FORMAT_V3, &b), Ok(((nets.clone(), p), Some(m))));
        assert_eq!(decode_version(FORMAT_V3, &b), Ok((nets.clone(), p)));
        assert_eq!(decode_version(FORMAT_V2, &b), Err(Error::TrailingBytes), "not a version 2 record");
        let none = encode_v3(&nets, None, None);
        assert_eq!(decode_record(FORMAT_V3, &none), Ok(((nets.clone(), None), None)));
        // Older records: no mark.
        assert_eq!(decode_record(FORMAT_V2, &encode_v2(&nets, p)), Ok(((nets.clone(), p), None)));
        for n in 0..b.len() {
            assert!(decode_record(FORMAT_V3, &b[..n]).is_err(), "cut at {n}");
        }
    }
}
