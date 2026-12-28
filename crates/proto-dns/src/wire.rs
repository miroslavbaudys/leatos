//! Minimal DNS wire format (RFC 1035): header, the (single) question,
//! resource-record walking for TTLs and addresses, and building local answers.
//!
//! Every read is bounds-checked; malformed input yields `Err`, never a panic.
//! Name decompression follows at most [`MAX_POINTERS`] pointers (no loops).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const HEADER_LEN: usize = 12;
const MAX_POINTERS: usize = 16;
const MAX_NAME_LEN: usize = 255;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_DS: u16 = 43;
/// QTYPE "*": every type.
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;

/// [`answer_cnames`] reads at most this many: a chain is a few names long,
/// and an answer full of them must not cost much time.
pub const MAX_CNAMES: usize = 16;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;
/// Of these, the upper bits are in the OPT record ([`has_extended_rcode`]).
const RCODE_BADVERS: u16 = 16;

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
/// Authentic Data: in a query, the client wants to know (RFC 6840 §5.7).
const FLAG_AD: u16 = 0x0020;
/// Checking Disabled (RFC 4035 §3.2.2): the client validates itself and
/// wants answers that failed validation upstream too.
const FLAG_CD: u16 = 0x0010;
/// DNSSEC OK (RFC 3225), the top bit of the OPT record's flags.
const EDNS_DO: u8 = 0x80;
/// UDP payload size announced in an OPT record we add (DNS flag day 2020).
const EDNS_UDP_SIZE: u16 = 1232;

/// Extended DNS Errors (RFC 8914): EDNS option code and the INFO-CODEs we
/// send.
pub const EDNS_OPTION_EDE: u16 = 15;
/// EDNS Padding (RFC 7830).
pub const EDNS_OPTION_PADDING: u16 = 12;
/// Queries over an encrypted transport are padded to a multiple of this
/// (RFC 8467 §4.1, block-length padding).
pub const QUERY_PAD_BLOCK: usize = 128;
pub const EDE_STALE_ANSWER: u16 = 3;
/// A resolution failure answered from the failure cache (RFC 9520).
pub const EDE_CACHED_ERROR: u16 = 13;
pub const EDE_BLOCKED: u16 = 15;
pub const EDE_STALE_NXDOMAIN: u16 = 19;
pub const EDE_NO_REACHABLE_AUTHORITY: u16 = 22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    BadName,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let w = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        Ok(Self {
            id: w(0),
            flags: w(2),
            qdcount: w(4),
            ancount: w(6),
            nscount: w(8),
            arcount: w(10),
        })
    }
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_QR != 0
    }
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0xf) as u8
    }
    pub fn rcode(&self) -> u8 {
        (self.flags & 0xf) as u8
    }
    pub fn recursion_desired(&self) -> bool {
        self.flags & FLAG_RD != 0
    }
    pub fn checking_disabled(&self) -> bool {
        self.flags & FLAG_CD != 0
    }
}

/// Whether `msg` carries an OPT record (EDNS, RFC 6891): only then may an
/// answer to it carry one.
pub fn has_edns(msg: &[u8]) -> bool {
    records(msg).is_ok_and(|recs| recs.iter().any(|r| r.section == 2 && r.rtype == TYPE_OPT))
}

/// Add an Extended DNS Error (RFC 8914) to `msg`: an option in its OPT
/// record, or a new OPT record (with DO when `dnssec_ok`) if it has none.
/// Only where nothing has to move: the OPT record (or, for a new one, the
/// message) must end the message, since compressed names may point into
/// what follows. False if it was left unchanged (malformed, OPT not last,
/// too long).
pub fn add_ede(msg: &mut Vec<u8>, code: u16, text: &str, dnssec_ok: bool) -> bool {
    let Ok((h, _, q_end)) = parse_query(msg) else {
        return false;
    };
    let Ok(recs) = records(msg) else {
        return false;
    };
    let end = recs.last().map_or(q_end, |r| r.rdata_offset + r.rdata_len);
    if end != msg.len() {
        return false; // trailing bytes
    }
    let mut option = Vec::with_capacity(6 + text.len());
    option.extend_from_slice(&EDNS_OPTION_EDE.to_be_bytes());
    option.extend_from_slice(&((2 + text.len()) as u16).to_be_bytes());
    option.extend_from_slice(&code.to_be_bytes());
    option.extend_from_slice(text.as_bytes());
    let opts: Vec<&RecordInfo> = recs.iter().filter(|r| r.section == 2 && r.rtype == TYPE_OPT).collect();
    match opts[..] {
        [] => {
            if h.arcount == u16::MAX {
                return false;
            }
            msg.push(0); // root
            msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
            msg.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
            msg.extend_from_slice(&[0, 0, if dnssec_ok { EDNS_DO } else { 0 }, 0]);
            msg.extend_from_slice(&(option.len() as u16).to_be_bytes());
            msg.extend_from_slice(&option);
            msg[10..12].copy_from_slice(&(h.arcount + 1).to_be_bytes());
        }
        [o] if o.rdata_offset + o.rdata_len == msg.len() => {
            let Ok(len) = u16::try_from(o.rdata_len + option.len()) else {
                return false;
            };
            msg[o.rdata_offset - 2..o.rdata_offset].copy_from_slice(&len.to_be_bytes());
            msg.extend_from_slice(&option);
        }
        _ => return false,
    }
    true
}

/// `query` padded to a multiple of `block` bytes with an EDNS Padding
/// option (RFC 7830; RFC 8467: 128 for queries), for an encrypted
/// transport only: plain DNS gains nothing from it. A Padding option the
/// query already has is replaced. Unchanged if its OPT record is not the
/// last record (an upstream query always has one: [`with_edns_size`]).
pub fn pad(query: &[u8], block: usize) -> Vec<u8> {
    let mut out = query.to_vec();
    let Some((rdata, opts, _)) = options_but_padding(query) else {
        return out;
    };
    let unpadded = rdata + opts.len() + 4;
    let fill = (block - unpadded % block.max(1)) % block.max(1);
    let Ok(rdlen) = u16::try_from(opts.len() + 4 + fill) else {
        return out;
    };
    out.truncate(rdata);
    out[rdata - 2..rdata].copy_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&opts);
    out.extend_from_slice(&EDNS_OPTION_PADDING.to_be_bytes());
    out.extend_from_slice(&(fill as u16).to_be_bytes());
    out.resize(out.len() + fill, 0);
    out
}

/// The last OPT record's rdata offset, its options but Padding, and
/// whether there was a Padding option; `None` without such a record
/// ([`last_opt`]) or with a broken option list.
fn options_but_padding(msg: &[u8]) -> Option<(usize, Vec<u8>, bool)> {
    let (start, _) = last_opt(msg)?;
    let rdata = start + 11; // root, type, class, ttl, rdlength
    let mut opts = Vec::new();
    let mut padded = false;
    let mut pos = rdata;
    while pos < msg.len() {
        if pos + 4 > msg.len() {
            return None;
        }
        let code = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        let end = pos.checked_add(4 + len).filter(|&e| e <= msg.len())?;
        if code == EDNS_OPTION_PADDING {
            padded = true;
        } else {
            opts.extend_from_slice(&msg[pos..end]);
        }
        pos = end;
    }
    Some((rdata, opts, padded))
}

/// Remove the EDNS Padding options from `msg`'s OPT record (an upstream's
/// answer over TLS, RFC 7830 / 8467: padding is for the encrypted hop
/// only; a client on plain DNS gets the answer without it). Only a last
/// OPT record ([`last_opt`]); false (unchanged) if there was no Padding
/// option or the option list is broken.
pub fn strip_padding(msg: &mut Vec<u8>) -> bool {
    let Some((rdata, opts, true)) = options_but_padding(msg) else {
        return false;
    };
    msg.truncate(rdata);
    msg[rdata - 2..rdata].copy_from_slice(&(opts.len() as u16).to_be_bytes());
    msg.extend_from_slice(&opts);
    true
}

/// Add a SOA record for `owner` to the authority section of a negative
/// answer (NXDOMAIN or no data) built by [`build_response`], so clients
/// may cache it for `ttl` seconds (RFC 2308 §3: the lower of the SOA's TTL
/// and its MINIMUM). The SOA names no real server, as for the zones
/// RFC 6303 serves locally: `localhost. nobody.invalid.`. False (and
/// unchanged) if `msg` already has authority or additional records or a
/// name does not fit.
pub fn add_soa(msg: &mut Vec<u8>, owner: &str, ttl: u32) -> bool {
    let Ok(h) = Header::parse(msg) else {
        return false;
    };
    let counts = [msg[8], msg[9], msg[10], msg[11]];
    if counts != [0; 4] || !h.is_response() {
        return false;
    }
    let mut rec = Vec::with_capacity(64);
    if write_name(&mut rec, owner).is_err() {
        return false;
    }
    rec.extend_from_slice(&TYPE_SOA.to_be_bytes());
    rec.extend_from_slice(&CLASS_IN.to_be_bytes());
    rec.extend_from_slice(&ttl.to_be_bytes());
    let mut rdata = Vec::with_capacity(48);
    let _ = write_name(&mut rdata, "localhost");
    let _ = write_name(&mut rdata, "nobody.invalid");
    for v in [1u32, 3600, 1200, 604_800, ttl] {
        rdata.extend_from_slice(&v.to_be_bytes()); // serial, refresh, retry, expire, minimum
    }
    rec.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    rec.extend_from_slice(&rdata);
    msg.extend_from_slice(&rec);
    msg[8..10].copy_from_slice(&1u16.to_be_bytes());
    true
}

/// The OPT record of `msg` if it is the last record and its owner is the
/// root (one zero byte, as RFC 6891 §6.1.2 requires): (record start,
/// class offset). Only such a record can be changed in place or cut off
/// without moving anything a compressed name may point to.
fn last_opt(msg: &[u8]) -> Option<(usize, usize)> {
    let recs = records(msg).ok()?;
    let o = recs.last().filter(|r| r.section == 2 && r.rtype == TYPE_OPT)?;
    let start = o.ttl_offset.checked_sub(5)?; // root, type, class
    (o.rdata_offset + o.rdata_len == msg.len() && msg[start] == 0).then_some((start, o.ttl_offset - 2))
}

/// `query` as the forwarder sends it upstream: announcing EDNS with
/// [`EDNS_UDP_SIZE`] bytes, in its own OPT record (size changed, options and
/// DO kept) or a new one (without DO) appended. Unchanged if its OPT record
/// is not the last record, or it cannot be parsed.
pub fn with_edns_size(query: &[u8]) -> Vec<u8> {
    let mut out = query.to_vec();
    let Ok((h, _, q_end)) = parse_query(query) else {
        return out;
    };
    if let Some((_, class)) = last_opt(query) {
        out[class..class + 2].copy_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
        return out;
    }
    let Ok(recs) = records(query) else {
        return out;
    };
    let end = recs.last().map_or(q_end, |r| r.rdata_offset + r.rdata_len);
    if has_edns(query) || end != query.len() || h.arcount == u16::MAX {
        return out;
    }
    out.push(0); // root
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // flags, no options
    out[10..12].copy_from_slice(&(h.arcount + 1).to_be_bytes());
    out
}

/// The query sent upstream for `query` (its question ends at `q_end`): the
/// question as the client spelled it, and an OPT record of our own. Of the
/// client's query only CD, AD and DO go along: the answer is cached for
/// everyone, so nothing else may shape it (RD off, EDNS options such as
/// Client Subnet, another EDNS version, further records).
pub fn upstream_query(query: &[u8], q_end: usize, id: u16) -> Vec<u8> {
    let flags = Header::parse(query).map_or(0, |h| h.flags & (FLAG_CD | FLAG_AD)) | FLAG_RD;
    let mut out = Vec::with_capacity(q_end + 11);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&query[HEADER_LEN..q_end]);
    let mut out = with_edns_size(&out);
    if dnssec_ok(query)
        && let Some((_, class)) = last_opt(&out)
    {
        out[class + 4] |= EDNS_DO;
    }
    out
}

/// The EDNS version of `msg`'s OPT record, if it has one.
pub fn edns_version(msg: &[u8]) -> Option<u8> {
    opt_ttl(msg).map(|t| msg[t + 1])
}

/// The answer to a query of an EDNS version we do not know: BADVERS (16),
/// with the version we do, 0 (RFC 6891 §6.1.3).
pub fn badvers_response(query: &[u8]) -> Option<Vec<u8>> {
    let mut out = with_edns_size(&error_response(query, (RCODE_BADVERS & 0xf) as u8)?);
    let (_, class) = last_opt(&out)?;
    out[class + 2] = (RCODE_BADVERS >> 4) as u8;
    Some(out)
}

/// The RCODE of `msg` has upper bits, in its OPT record (RFC 6891 §6.1.3):
/// an error the header's four bits do not show (BADVERS looks like NOERROR
/// there).
pub fn has_extended_rcode(msg: &[u8]) -> bool {
    opt_ttl(msg).is_some_and(|t| msg[t] != 0)
}

/// Where the TTL field of `msg`'s OPT record is: extended RCODE, version,
/// two bytes of flags.
fn opt_ttl(msg: &[u8]) -> Option<usize> {
    walk(msg).0.iter().find(|r| r.section == 2 && r.rtype == TYPE_OPT).map(|r| r.ttl_offset)
}

/// Make `msg`, an answer to the same question asked by somebody else, the
/// answer to `query` (at least its header and question): its ID, its RD bit
/// and the letters of its name as it spelled them (a client that mixes
/// their case checks them).
pub fn answer_to(msg: &mut [u8], query: &[u8]) {
    let (Ok(h), true) = (Header::parse(query), msg.len() >= HEADER_LEN) else { return };
    set_id(msg, h.id);
    msg[2] = msg[2] & !((FLAG_RD >> 8) as u8) | (h.flags & FLAG_RD).to_be_bytes()[0];
    let (Ok((_, _, end)), Ok((_, _, q_end))) = (parse_query(msg), parse_query(query)) else { return };
    let (Some(to), Some(from)) = (msg.get_mut(HEADER_LEN..end), query.get(HEADER_LEN..q_end)) else { return };
    if to.eq_ignore_ascii_case(from) {
        to.copy_from_slice(from);
    }
}

/// Remove `msg`'s OPT record (an answer for a client that sent no EDNS,
/// RFC 6891 §7). Only a last record ([`last_opt`]); false if there was
/// none to remove.
pub fn strip_opt(msg: &mut Vec<u8>) -> bool {
    let (Some((start, _)), Ok(h)) = (last_opt(msg), Header::parse(msg)) else {
        return false;
    };
    msg.truncate(start);
    msg[10..12].copy_from_slice(&(h.arcount - 1).to_be_bytes());
    true
}

/// The Extended DNS Error codes in `msg`'s OPT record.
pub fn ede_codes(msg: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    let Ok(recs) = records(msg) else {
        return out;
    };
    for r in recs.iter().filter(|r| r.section == 2 && r.rtype == TYPE_OPT) {
        let mut pos = r.rdata_offset;
        let end = r.rdata_offset + r.rdata_len;
        while pos + 4 <= end {
            let code = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
            let len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
            let data = pos + 4;
            if data + len > end {
                break;
            }
            if code == EDNS_OPTION_EDE && len >= 2 {
                out.push(u16::from_be_bytes([msg[data], msg[data + 1]]));
            }
            pos = data + len;
        }
    }
    out
}

/// The DO bit of `msg`'s OPT record: the sender wants DNSSEC records
/// (RRSIG, NSEC, …) in the answer. False without EDNS or when malformed.
pub fn dnssec_ok(msg: &[u8]) -> bool {
    records(msg).is_ok_and(|recs| {
        recs.iter()
            .find(|r| r.section == 2 && r.rtype == TYPE_OPT)
            .is_some_and(|r| msg[r.ttl_offset + 2] & EDNS_DO != 0)
    })
}

/// The question of a message, with the name lowercased (for cache keys).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Read a (possibly compressed) name at `pos`. Returns the dotted, lowercase
/// name (no trailing dot; root = "") and the offset just after the name
/// *at its original position*.
pub fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize), Error> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).ok_or(Error::Truncated)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => {
                return Ok((name, end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + len).ok_or(Error::Truncated)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &c in label {
                    if c == b'.' || !c.is_ascii() {
                        return Err(Error::BadName);
                    }
                    name.push(c.to_ascii_lowercase() as char);
                }
                if name.len() > MAX_NAME_LEN {
                    return Err(Error::BadName);
                }
                pos += 1 + len;
            }
            0xc0 => {
                let lo = *msg.get(pos + 1).ok_or(Error::Truncated)? as usize;
                jumps += 1;
                if jumps > MAX_POINTERS {
                    return Err(Error::BadName);
                }
                end.get_or_insert(pos + 2);
                pos = ((len & 0x3f) << 8) | lo;
            }
            _ => return Err(Error::BadName),
        }
    }
}

/// The offset just after the name at `pos`, whatever bytes its labels hold
/// (names on the wire may have any, RFC 2181 §11): for records whose owner
/// does not matter.
fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize, Error> {
    loop {
        let len = usize::from(*msg.get(pos).ok_or(Error::Truncated)?);
        match len & 0xc0 {
            0x00 if len == 0 => return Ok(pos + 1),
            0x00 => pos += 1 + len,
            0xc0 => return Ok(pos + 2),
            _ => return Err(Error::BadName),
        }
    }
}

/// Encode a dotted name (uncompressed).
pub fn write_name(out: &mut Vec<u8>, name: &str) -> Result<(), Error> {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            return Err(Error::BadName);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Parse the header and the single question. Returns the question and the
/// offset of the first byte after it.
pub fn parse_query(msg: &[u8]) -> Result<(Header, Question, usize), Error> {
    let h = Header::parse(msg)?;
    if h.qdcount != 1 {
        return Err(Error::Unsupported);
    }
    let (name, pos) = read_name(msg, HEADER_LEN)?;
    let f = msg.get(pos..pos + 4).ok_or(Error::Truncated)?;
    let q = Question {
        name,
        qtype: u16::from_be_bytes([f[0], f[1]]),
        qclass: u16::from_be_bytes([f[2], f[3]]),
    };
    Ok((h, q, pos + 4))
}

/// One resource record, located inside a message.
#[derive(Clone, Copy, Debug)]
pub struct RecordInfo {
    pub rtype: u16,
    pub ttl: u32,
    /// Offset of the 4-byte TTL field (for rewriting cached answers).
    pub ttl_offset: usize,
    pub rdata_offset: usize,
    pub rdata_len: usize,
    /// 0 = answer, 1 = authority, 2 = additional.
    pub section: u8,
}

/// Walk all answer/authority/additional records of a response.
pub fn records(msg: &[u8]) -> Result<Vec<RecordInfo>, Error> {
    let (recs, end) = walk(msg);
    end.map(|()| recs)
}

/// The records of `msg` up to the first that is damaged, and the error
/// there, if any.
fn walk(msg: &[u8]) -> (Vec<RecordInfo>, Result<(), Error>) {
    let mut out = Vec::new();
    let end = walk_into(msg, &mut out);
    (out, end)
}

fn walk_into(msg: &[u8], out: &mut Vec<RecordInfo>) -> Result<(), Error> {
    let (h, _, mut pos) = parse_query(msg)?;
    for (section, count) in [(0u8, h.ancount), (1, h.nscount), (2, h.arcount)] {
        for _ in 0..count {
            let p = skip_name(msg, pos)?;
            let f = msg.get(p..p + 10).ok_or(Error::Truncated)?;
            let rtype = u16::from_be_bytes([f[0], f[1]]);
            let ttl = u32::from_be_bytes([f[4], f[5], f[6], f[7]]);
            let rdata_len = u16::from_be_bytes([f[8], f[9]]) as usize;
            let rdata_offset = p + 10;
            if msg.len() < rdata_offset + rdata_len {
                return Err(Error::Truncated);
            }
            out.push(RecordInfo {
                rtype,
                ttl,
                ttl_offset: p + 4,
                rdata_offset,
                rdata_len,
                section,
            });
            pos = rdata_offset + rdata_len;
        }
    }
    Ok(())
}

/// Every address in the answer section, as far as the message makes sense:
/// a client may use an answer whose later records are damaged.
pub fn answer_ips(msg: &[u8]) -> Vec<IpAddr> {
    let (recs, _) = walk(msg);
    let v4 = answer_ipv4s(msg, &recs).into_iter().map(IpAddr::V4);
    v4.chain(answer_ipv6s(msg, &recs).into_iter().map(IpAddr::V6)).collect()
}

/// How long the negative answer with the SOA record `soa` holds (RFC 2308
/// §5): the lower of its TTL and its MINIMUM.
pub fn negative_ttl(msg: &[u8], soa: &RecordInfo) -> u32 {
    let end = soa.rdata_offset + soa.rdata_len;
    let minimum = msg.get(soa.rdata_offset..end).and_then(|d| d.last_chunk::<4>());
    minimum.map_or(soa.ttl, |m| soa.ttl.min(u32::from_be_bytes(*m)))
}

/// IPv4 addresses in the answer section.
pub fn answer_ipv4s(msg: &[u8], recs: &[RecordInfo]) -> Vec<Ipv4Addr> {
    recs.iter()
        .filter(|r| r.section == 0 && r.rtype == TYPE_A && r.rdata_len == 4)
        .map(|r| {
            let d = &msg[r.rdata_offset..r.rdata_offset + 4];
            Ipv4Addr::new(d[0], d[1], d[2], d[3])
        })
        .collect()
}

/// The names the CNAMEs in the answer section point to (lowercase, the first
/// [`MAX_CNAMES`]; unreadable ones left out). Reads as far as the message
/// makes sense: a client may use an answer whose later records are damaged.
pub fn answer_cnames(msg: &[u8]) -> Vec<String> {
    walk(msg)
        .0
        .iter()
        .filter(|r| r.section == 0 && r.rtype == TYPE_CNAME)
        .filter_map(|r| read_name(msg, r.rdata_offset).ok())
        .map(|(name, _)| name)
        .take(MAX_CNAMES)
        .collect()
}

/// AAAA addresses in the answer section.
pub fn answer_ipv6s(msg: &[u8], recs: &[RecordInfo]) -> Vec<Ipv6Addr> {
    recs.iter()
        .filter(|r| r.section == 0 && r.rtype == TYPE_AAAA && r.rdata_len == 16)
        .filter_map(|r| {
            let d: [u8; 16] = msg[r.rdata_offset..r.rdata_offset + 16].try_into().ok()?;
            Some(Ipv6Addr::from(d))
        })
        .collect()
}

pub fn set_id(msg: &mut [u8], id: u16) {
    if msg.len() >= 2 {
        msg[..2].copy_from_slice(&id.to_be_bytes());
    }
}

/// Local answer data.
#[derive(Clone, Debug)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    Cname(String),
}

/// Build a response to `query` (which has already passed `parse_query`):
/// copies the question, sets QR/AA/RA, the rcode and answers.
/// Answer names point at the question name (offset 12).
pub fn build_response(
    query: &[u8],
    question_end: usize,
    rcode: u8,
    answers: &[(Rdata, u32)],
    authoritative: bool,
) -> Vec<u8> {
    let qh = Header::parse(query).expect("query already parsed");
    let mut out = Vec::with_capacity(question_end + answers.len() * 32);
    out.extend_from_slice(&qh.id.to_be_bytes());
    let mut flags = FLAG_QR | FLAG_RA | (qh.flags & FLAG_RD) | (rcode as u16 & 0xf);
    if authoritative {
        flags |= FLAG_AA;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // NS, AR
    out.extend_from_slice(&query[HEADER_LEN..question_end]);
    for (rdata, ttl) in answers {
        out.extend_from_slice(&[0xc0, HEADER_LEN as u8]); // name = question
        let (rtype, data) = match rdata {
            Rdata::A(a) => (TYPE_A, a.octets().to_vec()),
            Rdata::Aaaa(a) => (TYPE_AAAA, a.octets().to_vec()),
            Rdata::Ptr(name) | Rdata::Cname(name) => {
                let mut d = Vec::new();
                if write_name(&mut d, name).is_err() {
                    continue;
                }
                (if matches!(rdata, Rdata::Ptr(_)) { TYPE_PTR } else { TYPE_CNAME }, d)
            }
        };
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

/// A minimal error response that echoes the question when possible.
pub fn error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    match parse_query(query) {
        Ok((_, _, end)) => Some(build_response(query, end, rcode, &[], false)),
        Err(_) => {
            let h = Header::parse(query).ok()?;
            let mut out = Vec::with_capacity(HEADER_LEN);
            out.extend_from_slice(&h.id.to_be_bytes());
            let flags = FLAG_QR | FLAG_RA | (h.flags & FLAG_RD) | rcode as u16;
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&[0; 8]);
            Some(out)
        }
    }
}

/// Build a query (used by tests and for health probes).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    let _ = write_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

pub fn is_truncated(msg: &[u8]) -> bool {
    Header::parse(msg).is_ok_and(|h| h.flags & FLAG_TC != 0)
}

/// The largest UDP answer `query`'s sender takes: its EDNS buffer size
/// (RFC 6891 §6.2.3), 512 without EDNS, never more than `cap` (what fits
/// in one datagram on the way back).
pub fn udp_limit(query: &[u8], cap: usize) -> usize {
    let edns = records(query).ok().and_then(|recs| {
        recs.iter()
            .find(|r| r.section == 2 && r.rtype == TYPE_OPT)
            .map(|r| u16::from_be_bytes([query[r.ttl_offset - 2], query[r.ttl_offset - 1]]) as usize)
    });
    edns.unwrap_or(512).clamp(512, cap.max(512))
}

/// `msg` for a client that takes at most `limit` bytes: unchanged if it
/// fits, else the header and question with TC set and no records
/// (RFC 2181 §9), so the client knows the answer did not fit.
pub fn fit(msg: &[u8], limit: usize) -> Vec<u8> {
    if msg.len() <= limit {
        return msg.to_vec();
    }
    let end = parse_query(msg).map_or(HEADER_LEN, |(_, _, end)| end).min(msg.len());
    let mut out = msg[..end].to_vec();
    if out.len() >= HEADER_LEN {
        let flags = u16::from_be_bytes([out[2], out[3]]) | FLAG_TC;
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        out[4..6].copy_from_slice(&u16::from(end > HEADER_LEN).to_be_bytes());
        out[6..12].fill(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn query_roundtrip() {
        let q = build_query(7, "Example.COM", TYPE_A);
        let (h, question, end) = parse_query(&q).unwrap();
        assert_eq!(h.id, 7);
        assert!(h.recursion_desired());
        assert_eq!(
            question,
            Question {
                name: "example.com".into(),
                qtype: TYPE_A,
                qclass: CLASS_IN
            }
        );
        assert_eq!(end, q.len());
    }

    #[test]
    fn negative_answers_carry_a_soa() {
        let q = build_query(9, "ghost.lan", TYPE_A);
        let (_, _, end) = parse_query(&q).unwrap();
        let mut r = build_response(&q, end, RCODE_NXDOMAIN, &[], true);
        assert!(add_soa(&mut r, "lan", 60));
        let recs = records(&r).unwrap();
        assert_eq!(recs.len(), 1);
        let soa = &recs[0];
        assert_eq!((soa.section, soa.rtype, soa.ttl), (1, TYPE_SOA, 60));
        // MNAME, RNAME, then five numbers; MINIMUM last.
        let rd = &r[soa.rdata_offset..soa.rdata_offset + soa.rdata_len];
        let (mname, p) = read_name(&r, soa.rdata_offset).unwrap();
        let (rname, p) = read_name(&r, p).unwrap();
        assert_eq!((mname.as_str(), rname.as_str()), ("localhost", "nobody.invalid"));
        assert_eq!(p + 20, soa.rdata_offset + soa.rdata_len);
        assert_eq!(&rd[rd.len() - 4..], &60u32.to_be_bytes());
        assert_eq!(read_name(&r, end).unwrap().0, "lan"); // right after the question
        // The root as owner (a single-label name), and only once.
        let mut r = build_response(&q, end, RCODE_NXDOMAIN, &[], true);
        assert!(add_soa(&mut r, "", 60));
        assert!(!add_soa(&mut r, "", 60));
        assert_eq!(records(&r).unwrap().len(), 1);
    }

    /// The option codes in `msg`'s last (OPT) record.
    fn option_codes(msg: &[u8]) -> Vec<u16> {
        let r = records(msg).unwrap().pop().unwrap();
        let (mut pos, end, mut out) = (r.rdata_offset, r.rdata_offset + r.rdata_len, Vec::new());
        while pos + 4 <= end {
            out.push(u16::from_be_bytes([msg[pos], msg[pos + 1]]));
            pos += 4 + u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        }
        out
    }

    #[test]
    fn queries_are_padded_to_the_block() {
        for name in ["a.example", "a-much-longer-name-0123456789.example", &"x.".repeat(60)] {
            let q = with_edns_size(&build_query(3, name, TYPE_A));
            let p = pad(&q, QUERY_PAD_BLOCK);
            assert_eq!(p.len() % QUERY_PAD_BLOCK, 0, "{name}");
            assert!(p.len() >= q.len() + 4 && p.len() < q.len() + 4 + QUERY_PAD_BLOCK);
            assert_eq!(parse_query(&p).unwrap().1, parse_query(&q).unwrap().1);
            let recs = records(&p).unwrap();
            assert_eq!((recs.len(), recs[0].rtype), (1, TYPE_OPT));
            // Padding again replaces it, keeps other options (EDE here).
            let mut e = p.clone();
            assert!(add_ede(&mut e, 3, "x", false));
            let pp = pad(&e, QUERY_PAD_BLOCK);
            assert_eq!(pp.len() % QUERY_PAD_BLOCK, 0);
            assert_eq!(ede_codes(&pp), vec![3]);
            assert_eq!(option_codes(&pp).iter().filter(|&&c| c == EDNS_OPTION_PADDING).count(), 1);
        }
        // Without an OPT record last: unchanged.
        let plain = build_query(4, "a.example", TYPE_A);
        assert_eq!(pad(&plain, QUERY_PAD_BLOCK), plain);
    }

    #[test]
    fn padding_is_stripped_from_answers_other_options_kept() {
        // An answer over TLS the way Cloudflare sends it: padded to 468.
        let q = with_edns_size(&build_query(5, "example.com", TYPE_A));
        let (_, _, end) = parse_query(&q).unwrap();
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let plain = with_edns_size(&build_response(&q, end, RCODE_NOERROR, &[(Rdata::A(ip), 300)], false));
        assert!(has_edns(&plain));
        let padded = pad(&plain, 468);
        assert_eq!(padded.len(), 468);
        let mut a = padded.clone();
        assert!(strip_padding(&mut a));
        assert_eq!(a, plain, "the OPT record as before padding");
        assert!(has_edns(&a));
        assert_eq!(answer_ipv4s(&a, &records(&a).unwrap()), vec![ip]);
        // Other options stay (EDE), only Padding goes.
        let mut e = plain.clone();
        assert!(add_ede(&mut e, 3, "stale", false));
        let mut ep = pad(&e, 128);
        assert!(strip_padding(&mut ep));
        assert_eq!((ep.clone(), ede_codes(&ep)), (e, vec![3]));
        // Nothing to strip, no OPT record, a broken option list: unchanged.
        let mut p2 = plain.clone();
        assert!(!strip_padding(&mut p2));
        assert_eq!(p2, plain);
        let mut no_opt = plain.clone();
        assert!(strip_opt(&mut no_opt));
        let before = no_opt.clone();
        assert!(!strip_padding(&mut no_opt));
        assert_eq!(no_opt, before);
        let mut broken = padded.clone();
        broken.push(0); // a trailing byte no option holds
        assert!(!strip_padding(&mut broken));
    }

    #[test]
    fn local_answer_parses_back() {
        let q = build_query(9, "nas.lan", TYPE_A);
        let (_, _, end) = parse_query(&q).unwrap();
        let r = build_response(
            &q,
            end,
            RCODE_NOERROR,
            &[(Rdata::A(Ipv4Addr::new(192, 168, 1, 10)), 60)],
            true,
        );
        let h = Header::parse(&r).unwrap();
        assert!(h.is_response());
        assert_eq!((h.id, h.ancount, h.rcode()), (9, 1, RCODE_NOERROR));
        let recs = records(&r).unwrap();
        assert_eq!(recs[0].ttl, 60);
        assert_eq!(
            answer_ipv4s(&r, &recs),
            vec![Ipv4Addr::new(192, 168, 1, 10)]
        );
    }

    #[test]
    fn udp_limits_and_fitting() {
        let q = build_query(5, "big.example", TYPE_A);
        assert_eq!(udp_limit(&q, 1472), 512, "no EDNS");
        let mut e = q.clone();
        e[11] = 1; // ARCOUNT
        e.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]); // OPT, 4096
        assert_eq!(udp_limit(&e, 1472), 1472, "capped");
        let class = e.len() - 8..e.len() - 6;
        e[class.clone()].copy_from_slice(&1232u16.to_be_bytes());
        assert_eq!(udp_limit(&e, 1472), 1232);
        e[class].copy_from_slice(&100u16.to_be_bytes());
        assert_eq!(udp_limit(&e, 1472), 512, "never below 512");

        let (_, _, end) = parse_query(&q).unwrap();
        let answers: Vec<_> = (0..60).map(|i| (Rdata::A(Ipv4Addr::new(10, 0, 0, i)), 60)).collect();
        let r = build_response(&q, end, RCODE_NOERROR, &answers, false);
        assert!(r.len() > 512);
        assert_eq!(fit(&r, 1472), r, "fits");
        let t = fit(&r, 512);
        assert!(is_truncated(&t));
        let h = Header::parse(&t).unwrap();
        assert_eq!((h.id, h.qdcount, h.ancount, h.nscount, h.arcount), (5, 1, 0, 0, 0));
        assert_eq!(parse_query(&t).unwrap().1.name, "big.example");
        assert_eq!(t.len(), end);
    }

    #[test]
    fn upstream_queries_announce_1232_bytes_and_answers_lose_opt_for_plain_clients() {
        let q = build_query(5, "x.example", TYPE_A);
        let up = with_edns_size(&q);
        assert!(has_edns(&up) && !dnssec_ok(&up));
        assert_eq!((udp_limit(&up, 4096), Header::parse(&up).unwrap().arcount), (1232, 1));
        assert_eq!(parse_query(&up).unwrap().1, parse_query(&q).unwrap().1);
        // The client's own OPT: size raised, DO and options kept.
        let mut e = q.clone();
        e[11] = 1;
        e.extend_from_slice(&[0, 0, 41, 0x02, 0x00, 0, 0, 0x80, 0, 0, 4, 0, 10, 0, 0]); // 512, DO, empty cookie
        let up = with_edns_size(&e);
        assert_eq!((up.len(), udp_limit(&up, 4096), dnssec_ok(&up)), (e.len(), 1232, true));
        assert_eq!(&up[up.len() - 6..], &e[e.len() - 6..]);

        // An answer with an OPT record, for a client that sent none.
        let (_, _, end) = parse_query(&q).unwrap();
        let mut a = build_response(&q, end, RCODE_NOERROR, &[(Rdata::A(Ipv4Addr::new(1, 2, 3, 4)), 60)], false);
        let plain = a.clone();
        assert!(add_ede(&mut a, EDE_STALE_ANSWER, "", false));
        assert!(strip_opt(&mut a));
        assert_eq!(a, plain);
        assert!(!strip_opt(&mut a), "nothing left to strip");
    }

    #[test]
    fn cname_targets_are_read_up_to_a_limit() {
        let q = build_query(1, "a.example", TYPE_A);
        let (_, _, end) = parse_query(&q).unwrap();
        let cname = |n: &str| (Rdata::Cname(n.into()), 60);
        let r = build_response(&q, end, RCODE_NOERROR, &[cname("B.Example"), (Rdata::Ptr("p.example".into()), 60), cname("c.example")], false);
        assert_eq!(answer_cnames(&r), ["b.example", "c.example"]);
        let many: Vec<_> = (0..MAX_CNAMES + 5).map(|i| cname(&alloc::format!("n{i}.example"))).collect();
        let r = build_response(&q, end, RCODE_NOERROR, &many, false);
        assert_eq!(answer_cnames(&r).len(), MAX_CNAMES);
        // Damaged after the CNAME: records() gives up, this does not.
        let mut r = build_response(&q, end, RCODE_NOERROR, &[cname("b.example"), (Rdata::A(Ipv4Addr::LOCALHOST), 60)], false);
        r.truncate(r.len() - 1);
        assert!(records(&r).is_err());
        assert_eq!(answer_cnames(&r), ["b.example"]);
    }

    #[test]
    fn pointer_loops_are_rejected() {
        let mut m = build_query(1, "a", TYPE_A);
        // Replace the question name with a pointer to itself.
        m.truncate(HEADER_LEN);
        m.extend_from_slice(&[0xc0, HEADER_LEN as u8, 0, 1, 0, 1]);
        assert_eq!(parse_query(&m).unwrap_err(), Error::BadName);
    }

    #[test]
    fn fuzz_never_panics() {
        let q = build_query(3, "www.example.com", TYPE_A);
        let (_, _, end) = parse_query(&q).unwrap();
        let mut base = build_response(
            &q,
            end,
            0,
            &[
                (Rdata::A(Ipv4Addr::new(1, 2, 3, 4)), 300),
                (Rdata::Ptr("x.y".into()), 5),
            ],
            false,
        );
        // With an OPT record carrying an EDE, so the EDNS walkers see one.
        assert!(add_ede(&mut base, EDE_STALE_ANSWER, "x", true));
        let mut seed = 0x1234_5678_u32;
        for _ in 0..20_000 {
            let mut b = base.clone();
            for _ in 0..6 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let i = seed as usize % b.len();
                b[i] = (seed >> 8) as u8;
            }
            b.truncate((seed as usize >> 3) % (b.len() + 1));
            let _ = parse_query(&b);
            if let Ok(recs) = records(&b) {
                let _ = answer_ipv4s(&b, &recs);
            }
            let _ = error_response(&b, RCODE_FORMERR);
            let _ = udp_limit(&b, 1472);
            let _ = fit(&b, 20);
            let _ = (dnssec_ok(&b), has_edns(&b), ede_codes(&b));
            let _ = add_ede(&mut b.clone(), EDE_BLOCKED, "fuzz", false);
            let _ = with_edns_size(&b);
            let mut s = b.clone();
            if strip_opt(&mut s) {
                assert!(!has_edns(&s), "an OPT record left after stripping");
            }
        }
    }

    #[test]
    fn extended_dns_errors_are_added_where_nothing_moves() {
        let q = build_query(5, "x.example", TYPE_A);
        let (_, _, end) = parse_query(&q).unwrap();
        // No OPT yet: one is added (DO echoed on request), ARCOUNT + 1.
        let mut m = error_response(&q, RCODE_SERVFAIL).unwrap();
        assert!(add_ede(&mut m, EDE_NO_REACHABLE_AUTHORITY, "no upstream", true));
        assert_eq!(Header::parse(&m).unwrap().arcount, 1);
        assert!(dnssec_ok(&m) && has_edns(&m));
        assert_eq!(ede_codes(&m), vec![EDE_NO_REACHABLE_AUTHORITY]);
        // An OPT at the end: the option is appended to it.
        assert!(add_ede(&mut m, EDE_STALE_ANSWER, "", true));
        assert_eq!(ede_codes(&m), vec![EDE_NO_REACHABLE_AUTHORITY, EDE_STALE_ANSWER]);
        assert_eq!(Header::parse(&m).unwrap().arcount, 1);
        // An answer with records keeps them intact.
        let mut a = build_response(&q, end, RCODE_NOERROR, &[(Rdata::A(Ipv4Addr::new(1, 2, 3, 4)), 60)], false);
        assert!(add_ede(&mut a, EDE_STALE_ANSWER, "", false));
        assert_eq!(answer_ipv4s(&a, &records(&a).unwrap()), vec![Ipv4Addr::new(1, 2, 3, 4)]);
        assert!(!dnssec_ok(&a));
        // OPT not last, trailing bytes, garbage: unchanged.
        let mut not_last = m.clone();
        not_last.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]); // root A
        not_last[11] += 1;
        let before = not_last.clone();
        assert!(!add_ede(&mut not_last, EDE_STALE_ANSWER, "", false));
        assert_eq!(not_last, before);
        let mut trailing = error_response(&q, RCODE_SERVFAIL).unwrap();
        trailing.push(0);
        assert!(!add_ede(&mut trailing, EDE_STALE_ANSWER, "", false));
        let mut junk = vec![1, 2, 3];
        assert!(!add_ede(&mut junk, EDE_STALE_ANSWER, "", false));
        assert!(ede_codes(&junk).is_empty());
    }
}
