//! The blocklist set as saved on the data partition (docs/data-partition.md
//! §6, docs/dns-blocklists.md §8): the hash key and, per list, its URL,
//! HTTP validators, when it was fetched, and its entries. The record
//! around it (CRC, slot choice) is `config_store`'s; this is its payload.
//!
//! Payload version 1, little endian: magic `LBLK`, version u16, the key
//! (16 bytes), the count of lists u16; per list: URL, ETag, Last-Modified
//! (each a u16 length, `0xffff` = none, then UTF-8), the fetch time (Unix
//! seconds, 0 = unknown) i64, the body's size u64, the list's length u32
//! and the list (`List::encode`). Decoding checks everything and never
//! panics: a payload that fails any check is not used (fetched as if
//! there were none).

use crate::block::{HashKey, List, MAX_ENTRIES, MAX_SOURCES, Reader};
use alloc::string::String;
use alloc::vec::Vec;

pub const MAGIC: [u8; 4] = *b"LBLK";
pub const VERSION: u16 = 1;
/// A URL, ETag or Last-Modified longer than this is not saved (the list
/// is left out).
pub const MAX_TEXT: usize = 2048;
const NONE: u16 = 0xffff;

/// One list to save.
pub struct SaveList<'a> {
    pub url: &'a str,
    pub etag: Option<&'a str>,
    pub last_modified: Option<&'a str>,
    /// When it was fetched (Unix seconds, 0 = unknown).
    pub fetched_unix: i64,
    /// Its body's size.
    pub bytes: u64,
    pub list: &'a List,
}

/// One list read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedList {
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_unix: i64,
    pub bytes: u64,
    pub list: List,
}

/// A saved set read back.
#[derive(Debug, PartialEq, Eq)]
pub struct SavedSet {
    pub key: HashKey,
    pub lists: Vec<SavedList>,
}

fn text(out: &mut Vec<u8>, t: Option<&str>) {
    match t {
        None => out.extend(NONE.to_le_bytes()),
        Some(t) => {
            out.extend((t.len() as u16).to_le_bytes());
            out.extend(t.as_bytes());
        }
    }
}

/// The payload for `key` and `lists` (at most [`MAX_SOURCES`]; a list
/// with a text over [`MAX_TEXT`] is left out).
pub fn encode(key: &HashKey, lists: &[SaveList<'_>]) -> Vec<u8> {
    let fits = |l: &&SaveList<'_>| {
        [Some(l.url), l.etag, l.last_modified].iter().flatten().all(|t| t.len() <= MAX_TEXT)
    };
    let lists: Vec<&SaveList<'_>> = lists.iter().filter(fits).take(MAX_SOURCES).collect();
    let mut out = Vec::with_capacity(32 + lists.iter().map(|l| 64 + l.list.len() * 8).sum::<usize>());
    out.extend(MAGIC);
    out.extend(VERSION.to_le_bytes());
    out.extend(key.bytes());
    out.extend((lists.len() as u16).to_le_bytes());
    for l in lists {
        text(&mut out, Some(l.url));
        text(&mut out, l.etag);
        text(&mut out, l.last_modified);
        out.extend(l.fetched_unix.to_le_bytes());
        out.extend(l.bytes.to_le_bytes());
        let at = out.len();
        out.extend(0u32.to_le_bytes());
        l.list.encode(&mut out);
        let n = (out.len() - at - 4) as u32;
        out[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    out
}

fn read_text(r: &mut Reader<'_>) -> Option<Option<String>> {
    let n = r.u16()?;
    if n == NONE {
        return Some(None);
    }
    if n as usize > MAX_TEXT {
        return None;
    }
    let t = core::str::from_utf8(r.take(n as usize)?).ok()?;
    Some(Some(t.into()))
}

/// The payload read back: `None` unless every part checks (magic, version,
/// texts, each list, nothing left over, entries over all lists at most
/// [`MAX_ENTRIES`]).
pub fn decode(payload: &[u8]) -> Option<SavedSet> {
    let mut r = Reader(payload);
    if r.take(4)? != MAGIC || r.u16()? != VERSION {
        return None;
    }
    let key = HashKey::new(r.take(16)?.try_into().ok()?);
    let n = r.u16()? as usize;
    if n > MAX_SOURCES {
        return None;
    }
    let mut lists = Vec::with_capacity(n);
    let mut entries = 0;
    for _ in 0..n {
        let url = read_text(&mut r)??;
        let etag = read_text(&mut r)?;
        let last_modified = read_text(&mut r)?;
        let fetched_unix = r.u64()? as i64;
        let bytes = r.u64()?;
        let len = r.u32()? as usize;
        let list = List::decode(r.take(len)?)?;
        entries += list.len();
        if entries > MAX_ENTRIES {
            return None;
        }
        lists.push(SavedList { url, etag, last_modified, fetched_unix, bytes, list });
    }
    r.0.is_empty().then_some(SavedSet { key, lists })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{ListBuilder, RUN};

    fn list(key: HashKey, names: &[&str]) -> List {
        let mut b = ListBuilder::new(key, MAX_ENTRIES);
        for n in names {
            b.add(n, true, n.starts_with("ok.")).unwrap();
        }
        b.finish().unwrap()
    }

    #[test]
    fn round_trip() {
        let key = HashKey::new([7; 16]);
        let a = list(key, &["ads.example", "ok.ads.example", "tracker.example"]);
        // More than one sorted run.
        let many: Vec<String> = (0..RUN + 100).map(|i| alloc::format!("n{i}.example")).collect();
        let b = list(key, &many.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        let empty = List::default();
        let p = encode(
            &key,
            &[
                SaveList { url: "https://a.example/l.txt", etag: Some("\"x1\""), last_modified: None, fetched_unix: 1_700_000_000, bytes: 123, list: &a },
                SaveList { url: "https://b.example/", etag: None, last_modified: Some("Sat, 05 Dec 2026 10:00:00 GMT"), fetched_unix: 0, bytes: 9, list: &b },
                SaveList { url: "https://c.example/", etag: None, last_modified: None, fetched_unix: -1, bytes: 0, list: &empty },
            ],
        );
        let s = decode(&p).unwrap();
        assert_eq!(s.key, key);
        assert_eq!(s.lists.len(), 3);
        assert_eq!((s.lists[0].url.as_str(), s.lists[0].etag.as_deref()), ("https://a.example/l.txt", Some("\"x1\"")));
        assert_eq!(s.lists[0].list, a);
        assert_eq!(s.lists[1].list, b);
        assert_eq!(s.lists[1].last_modified.as_deref(), Some("Sat, 05 Dec 2026 10:00:00 GMT"));
        assert_eq!((s.lists[2].fetched_unix, &s.lists[2].list), (-1, &empty));
        // Every cut and every flipped byte: no panic; cuts never decode.
        for n in 0..p.len() {
            assert!(decode(&p[..n]).is_none(), "cut at {n}");
        }
        assert!(decode(&[p.as_slice(), &[0]].concat()).is_none(), "trailing byte");
        for i in (0..p.len()).step_by(7) {
            let mut q = p.clone();
            q[i] ^= 0x5a;
            let _ = decode(&q);
        }
    }

    #[test]
    fn refusals() {
        let key = HashKey::new([1; 16]);
        let a = list(key, &["ads.example", "b.example", "c.example"]);
        let ok = |l: &List| encode(&key, &[SaveList { url: "https://a/", etag: None, last_modified: None, fetched_unix: 0, bytes: 0, list: l }]);
        let p = ok(&a);
        assert!(decode(&p).is_some());
        let mut bad = p.clone();
        bad[4] = 2; // version
        assert!(decode(&bad).is_none());
        // An unsorted run: the first two block keys swapped. The list
        // starts after the header (24), the URL (2 + 10), no ETag and no
        // Last-Modified (2 + 2), the time (8), the size (8) and its length
        // (4); its keys after the stats (32) and n, n_ends (8).
        let keys_at = 24 + 12 + 4 + 8 + 8 + 4 + 32 + 8;
        assert_eq!(u32::from_le_bytes(p[keys_at - 8..keys_at - 4].try_into().unwrap()), 3);
        let mut unsorted = p.clone();
        let (k0, k1) = (keys_at, keys_at + 8);
        let first: Vec<u8> = unsorted[k0..k0 + 8].to_vec();
        let second: Vec<u8> = unsorted[k1..k1 + 8].to_vec();
        unsorted[k0..k0 + 8].copy_from_slice(&second);
        unsorted[k1..k1 + 8].copy_from_slice(&first);
        assert!(decode(&unsorted).is_none(), "an unsorted run");
        // A text over the limit leaves its list out.
        let long = "x".repeat(MAX_TEXT + 1);
        let q = encode(&key, &[SaveList { url: &long, etag: None, last_modified: None, fetched_unix: 0, bytes: 0, list: &a }]);
        assert_eq!(decode(&q).unwrap().lists.len(), 0);
    }
}
