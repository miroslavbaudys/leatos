//! Bounded response cache with TTL aging.
//!
//! Entries store the upstream response bytes plus the offsets of every TTL
//! field; on a hit the TTLs are rewritten with the remaining lifetime, so
//! clients never see stale TTLs. Eviction removes the soonest-expiring
//! entry when full (O(log n)).
//!
//! Entries are keyed by the question and the client's DNSSEC flags
//! ([`Key`]): an answer for a client without DO has no RRSIGs, and one for
//! a client with CD may have failed validation upstream; neither may reach
//! a client asking otherwise.
//!
//! Prefetch: each entry keeps the upstream query that filled it. A hit in
//! the last [`PREFETCH_DIVISOR`]th of the entry's lifetime is marked
//! [`Hit::refresh`], and the resolver sends that query again, so popular
//! names are renewed before they expire. Resending the same query (EDNS
//! included) means the answer fits as the cached one did: a truncated
//! answer is never cached, so the query that filled an entry got a whole
//! one.
//!
//! Serve-stale (RFC 8767): an expired entry is kept for up to
//! `max_stale` more ([`Cache::set_max_stale_secs`], 0 = off). It is never a
//! hit; the resolver asks [`Cache::stale`] for it when the upstream does
//! not answer in time or fails, and gets it with every TTL set to
//! [`STALE_TTL`]. [`Cache::mark_failed`] records a failed refresh: for
//! [`FAILURE_RECHECK_MS`] the stale answer is given without asking again
//! ([`Cache::failed_recently`]). Stale entries expire first, so eviction
//! takes them before live ones.
//!
//! Expired entries are not swept: one goes when it is looked up past the
//! stale window, or when a full cache evicts it. [`Cache::fill`] tells
//! them apart: live, stale (serve-stale may still use it) and expired
//! (dead, waiting to be evicted or replaced).

use crate::wire::{self, Question};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

/// Upper bound for any cached TTL (seconds).
pub const MAX_TTL: u32 = 86_400;
/// Negative answers (NXDOMAIN / NODATA) without SOA are cached this long.
pub const DEFAULT_NEGATIVE_TTL: u32 = 60;
/// A hit with less than 1/`PREFETCH_DIVISOR` of the TTL left asks for a
/// refresh.
pub const PREFETCH_DIVISOR: u64 = 10;
/// Entries with a shorter TTL (seconds) are never refreshed early.
pub const PREFETCH_MIN_TTL: u32 = 10;
/// TTL of a stale answer (RFC 8767 §4: 30 s).
pub const STALE_TTL: u32 = 30;
/// After a failed refresh, stale answers without asking upstream for this
/// long (RFC 8767 §5, "failure recheck timer": 30 s).
pub const FAILURE_RECHECK_MS: u64 = 30_000;

/// What a cached answer is for: the question, and the DNSSEC flags of the
/// query that got it (they change what the upstream puts in the answer).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub question: Question,
    /// DO (RFC 3225): DNSSEC records wanted.
    pub dnssec_ok: bool,
    /// CD (RFC 4035): unvalidated answers accepted.
    pub checking_disabled: bool,
}

impl Key {
    /// The key of `query` (a client's or an upstream query), whose question
    /// is `question`.
    pub fn of(query: &[u8], question: Question) -> Self {
        Key {
            question,
            dnssec_ok: wire::dnssec_ok(query),
            checking_disabled: wire::Header::parse(query).is_ok_and(|h| h.checking_disabled()),
        }
    }
}

struct Entry {
    response: Vec<u8>,
    /// The upstream query that got `response` (for prefetch).
    query: Vec<u8>,
    ttl_offsets: Vec<usize>,
    /// Where the answer's CNAMEs lead ([`wire::answer_cnames`]).
    cnames: Vec<String>,
    stored_ms: u64,
    expires_ms: u64,
    /// Until then, a stale entry is answered without asking upstream.
    failed_until_ms: u64,
}

/// A cache hit.
#[derive(Debug)]
pub struct Hit {
    /// The response with the client's ID and aged TTLs.
    pub data: Vec<u8>,
    /// Close to expiry: the upstream query to renew the entry with (the
    /// ID still the old one's).
    pub refresh: Option<Vec<u8>>,
}

/// How full the cache is, at one moment ([`Cache::fill`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fill {
    /// Not expired: answered from the cache.
    pub live: usize,
    /// Expired, but within the stale window: answered only when the
    /// upstream fails (RFC 8767).
    pub stale: usize,
    /// Past the stale window: dead, kept until evicted or replaced.
    pub expired: usize,
    /// The size limit (entries).
    pub limit: usize,
    /// Bytes of the cached answers, their queries and keys (the maps'
    /// own overhead not counted).
    pub bytes: usize,
    /// Since start: [`Cache::evicted`].
    pub evicted: u64,
    /// Since start: [`Cache::evicted_live`].
    pub evicted_live: u64,
}

impl Fill {
    /// Entries held, whatever their state.
    pub fn total(&self) -> usize {
        self.live + self.stale + self.expired
    }
}

pub struct Cache {
    max_entries: usize,
    /// How long an expired entry is kept for stale answers.
    max_stale_ms: u64,
    entries: BTreeMap<Key, Entry>,
    by_expiry: BTreeSet<(u64, Key)>,
    /// Sum of [`entry_bytes`] over `entries`.
    bytes: usize,
    pub hits: u64,
    pub misses: u64,
    /// Entries evicted to make room for a new one (a full cache).
    pub evicted: u64,
    /// Of `evicted`, those still live: answers thrown away before their
    /// TTL ran out, so the cache is too small for the names asked.
    pub evicted_live: u64,
}

/// What an entry costs, as [`Fill::bytes`] counts it: the answer, the
/// query, the TTL offsets, the CNAME targets and the name (in both maps).
fn entry_bytes(q: &Key, e: &Entry) -> usize {
    e.response.len()
        + e.query.len()
        + e.ttl_offsets.len() * core::mem::size_of::<usize>()
        + e.cnames.iter().map(|n| core::mem::size_of::<String>() + n.len()).sum::<usize>()
        + 2 * q.question.name.len()
}

impl Cache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_stale_ms: 0,
            entries: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            bytes: 0,
            hits: 0,
            misses: 0,
            evicted: 0,
            evicted_live: 0,
        }
    }

    /// Change the size limit; when it shrinks, the soonest-expiring
    /// entries go first.
    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(1);
        while self.entries.len() > self.max_entries && self.evict_first().is_some() {}
    }

    /// Remove the soonest-expiring entry; its expiry time.
    fn evict_first(&mut self) -> Option<u64> {
        let (expires_ms, q) = self.by_expiry.pop_first()?;
        if let Some(e) = self.entries.remove(&q) {
            self.bytes -= entry_bytes(&q, &e);
        }
        Some(expires_ms)
    }

    /// Keep expired entries this long for stale answers (0 = off: an
    /// entry is gone once expired).
    pub fn set_max_stale_secs(&mut self, secs: u32) {
        self.max_stale_ms = secs as u64 * 1000;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Live, stale and expired entries at `now_ms`, the limit and the
    /// bytes held. O(n): for status pages, not per query.
    pub fn fill(&self, now_ms: u64) -> Fill {
        let mut f = Fill {
            limit: self.max_entries,
            bytes: self.bytes,
            evicted: self.evicted,
            evicted_live: self.evicted_live,
            ..Fill::default()
        };
        for &(expires_ms, _) in &self.by_expiry {
            if expires_ms > now_ms {
                f.live += 1;
            } else if now_ms < expires_ms + self.max_stale_ms {
                f.stale += 1;
            } else {
                f.expired += 1;
            }
        }
        f
    }

    /// Remove the entries whose answer `keep` turns down.
    pub fn retain(&mut self, keep: impl Fn(&Key, &[u8]) -> bool) {
        let drop: Vec<Key> = self.entries.iter().filter(|(k, e)| !keep(k, &e.response)).map(|(k, _)| k.clone()).collect();
        for k in &drop {
            self.remove(k);
        }
    }

    fn remove(&mut self, q: &Key) {
        if let Some(e) = self.entries.remove(q) {
            self.by_expiry.remove(&(e.expires_ms, q.clone()));
            self.bytes -= entry_bytes(q, &e);
        }
    }

    /// Store an upstream response (already validated for `q`) and the
    /// upstream `query` it answered.
    pub fn insert(&mut self, now_ms: u64, q: Key, response: &[u8], query: &[u8]) {
        let Ok(recs) = wire::records(response) else {
            return;
        };
        let Ok(h) = wire::Header::parse(response) else {
            return;
        };
        if wire::is_truncated(response) {
            return;
        }
        let answers = || recs.iter().filter(|r| r.section == 0);
        // CNAMEs that lead to no record of the type asked for are a
        // negative answer (RFC 2308 §2.2) that holds as long as they do.
        let qtype = q.question.qtype;
        let positive = answers().any(|r| r.rtype == qtype || qtype == wire::TYPE_ANY);
        let negative = match h.rcode() {
            wire::RCODE_NOERROR if positive => None,
            wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN => Some(
                recs.iter()
                    .find(|r| r.section == 1 && r.rtype == wire::TYPE_SOA)
                    .map_or(DEFAULT_NEGATIVE_TTL, |r| wire::negative_ttl(response, r)),
            ),
            _ => return, // never cache SERVFAIL, REFUSED, …
        };
        let ttl = answers().map(|r| r.ttl).chain(negative).min().unwrap_or(0).min(MAX_TTL);
        if ttl == 0 {
            return;
        }
        let ttl_offsets = recs
            .iter()
            .filter(|r| r.rtype != wire::TYPE_OPT)
            .map(|r| r.ttl_offset)
            .collect();
        self.remove(&q);
        while self.entries.len() >= self.max_entries {
            let Some(expires_ms) = self.evict_first() else {
                break;
            };
            self.evicted += 1;
            if expires_ms > now_ms {
                self.evicted_live += 1;
            }
        }
        let expires_ms = now_ms + ttl as u64 * 1000;
        let e = Entry {
            response: response.to_vec(),
            query: query.to_vec(),
            ttl_offsets,
            cnames: wire::answer_cnames(response),
            stored_ms: now_ms,
            expires_ms,
            failed_until_ms: 0,
        };
        self.bytes += entry_bytes(&q, &e);
        self.by_expiry.insert((expires_ms, q.clone()));
        self.entries.insert(q, e);
    }

    /// A cached response for `q` with `id` and aged TTLs, if still valid.
    pub fn get(&mut self, now_ms: u64, q: &Key, id: u16) -> Option<Hit> {
        let Some(e) = self.entries.get(q) else {
            self.misses += 1;
            return None;
        };
        if e.expires_ms <= now_ms {
            // Kept while it may still serve a stale answer.
            if now_ms >= e.expires_ms + self.max_stale_ms {
                self.remove(q);
            }
            self.misses += 1;
            return None;
        }
        let elapsed = ((now_ms - e.stored_ms) / 1000) as u32;
        let mut out = e.response.clone();
        for &off in &e.ttl_offsets {
            let old = u32::from_be_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
            out[off..off + 4].copy_from_slice(&old.saturating_sub(elapsed).max(1).to_be_bytes());
        }
        wire::set_id(&mut out, id);
        self.hits += 1;
        let lifetime = e.expires_ms - e.stored_ms;
        let left = e.expires_ms - now_ms;
        let refresh = (lifetime >= PREFETCH_MIN_TTL as u64 * 1000 && left * PREFETCH_DIVISOR < lifetime)
            .then(|| e.query.clone());
        Some(Hit { data: out, refresh })
    }

    /// Where the CNAMEs of the answer held for `q` lead (live or stale;
    /// none held: nothing).
    pub fn cnames(&self, q: &Key) -> &[String] {
        self.entries.get(q).map_or(&[], |e| &e.cnames)
    }

    /// [`Self::cnames`] of every answer held for `name` (lowercase, no
    /// trailing dot), whatever its type.
    pub fn cnames_of<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [String]> {
        let first = Key {
            question: Question { name: name.into(), qtype: 0, qclass: 0 },
            dnssec_ok: false,
            checking_disabled: false,
        };
        self.entries.range(first..).take_while(move |(k, _)| k.question.name == name).map(|(_, e)| &e.cnames[..])
    }

    /// The expired entry for `q` within the stale window.
    fn stale_entry(&self, now_ms: u64, q: &Key) -> Option<&Entry> {
        self.entries
            .get(q)
            .filter(|e| e.expires_ms <= now_ms && now_ms < e.expires_ms + self.max_stale_ms)
    }

    /// A stale answer for `q` with `id`, every TTL [`STALE_TTL`], if the
    /// entry expired less than `max_stale` ago.
    pub fn stale(&self, now_ms: u64, q: &Key, id: u16) -> Option<Vec<u8>> {
        let e = self.stale_entry(now_ms, q)?;
        let mut out = e.response.clone();
        for &off in &e.ttl_offsets {
            out[off..off + 4].copy_from_slice(&STALE_TTL.to_be_bytes());
        }
        wire::set_id(&mut out, id);
        Some(out)
    }

    /// A refresh of the stale entry for `q` failed: answer it stale
    /// without asking for [`FAILURE_RECHECK_MS`].
    pub fn mark_failed(&mut self, now_ms: u64, q: &Key) {
        if self.stale_entry(now_ms, q).is_some()
            && let Some(e) = self.entries.get_mut(q)
        {
            e.failed_until_ms = now_ms + FAILURE_RECHECK_MS;
        }
    }

    /// Forget what [`Self::mark_failed`] noted: there are other servers to
    /// ask now.
    pub fn clear_failed(&mut self) {
        for e in self.entries.values_mut() {
            e.failed_until_ms = 0;
        }
    }

    /// Whether `q` is stale and its last refresh failed less than
    /// [`FAILURE_RECHECK_MS`] ago.
    pub fn failed_recently(&self, now_ms: u64, q: &Key) -> bool {
        self.stale_entry(now_ms, q).is_some_and(|e| now_ms < e.failed_until_ms)
    }
}
