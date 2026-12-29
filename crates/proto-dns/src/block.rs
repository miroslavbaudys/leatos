//! DNS blocking (docs/dns-blocklists.md §3): names to block, from the
//! config's `allow` / `deny` and from blocklists in the formats they come
//! in, kept as keyed 64-bit hashes.
//!
//! - [`ListBuilder`]: one source (a list's text fed in chunks of any size,
//!   or names added one by one) into a [`List`] of sorted runs: every
//!   [`RUN`] entries are sorted as they come, so no step sorts a whole list.
//! - [`SetBuilder`]: the sources' runs merged in steps of a bounded number
//!   of entries ([`SetBuilder::step`]), so the caller can yield between
//!   them (a 1M-entry sort at once takes about 100 ms on a 1 GHz core);
//!   [`BlockSet::new`] does it in one go.
//! - [`BlockSet`]: the sources merged, each with the views it applies to;
//!   [`BlockSet::check`] says whether a name is blocked for a view.
//!
//! An entry is the SipHash-2-4 of the name under a [`HashKey`] (random per
//! boot, so nobody can aim for a collision), its lowest bit replaced by
//! "subdomains too": 8 bytes, plus a 16-bit mask of the sources holding it.
//! A false match needs a 63-bit collision.
//!
//! Formats, per line (§3.1): hosts (`0.0.0.0 x`, every name after the
//! address, exact), plain domains (`x`, exact), `*.x`, adblock `||x^` and
//! dnsmasq `address=/x/…`, `local=/x/`, `server=/x/` (x and its
//! subdomains), adblock exceptions `@@||x^` (allowed, with subdomains).
//! Comments (`#`, `!`) and empty lines are skipped; anything else (regexes,
//! `$` modifiers, single labels, addresses as names) is ignored and counted.

use crate::siphash::siphash24;
use crate::zone::View;
use alloc::collections::BinaryHeap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;
use core::net::IpAddr;

/// Sources at most: the config's own `allow` / `deny` and up to 15 lists.
pub const MAX_SOURCES: usize = 16;
/// Entries at most, over all sources (docs/dns-blocklists.md §3.2).
pub const MAX_ENTRIES: usize = 2_000_000;
/// Longer lines are skipped (counted as ignored).
pub const MAX_LINE: usize = 1024;
/// TTL of a blocked answer, and the minimum of its SOA.
pub const TTL: u32 = 10;
/// Entries sorted at a time while a list is read (about 1 ms on a 1 GHz
/// core).
pub const RUN: usize = 8192;

/// The entry bit "and its subdomains".
const SUB: u64 = 1;

/// The key of the entries' hash: random, kept with a saved set
/// (`block_saved`) as long as its lists are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HashKey([u8; 16]);

impl HashKey {
    pub fn new(bytes: [u8; 16]) -> Self {
        HashKey(bytes)
    }

    /// The key itself (to save it with the lists it hashed).
    pub fn bytes(&self) -> [u8; 16] {
        self.0
    }

    fn hash(&self, name: &str) -> u64 {
        siphash24(&self.0, name.as_bytes()) & !SUB
    }
}

impl fmt::Debug for HashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashKey(..)")
    }
}

/// What one source held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListStats {
    /// Lines read (comments and empty lines included).
    pub lines: u64,
    /// Names to block that were taken (duplicates included).
    pub blocked: u64,
    /// Names to allow that were taken.
    pub allowed: u64,
    /// Lines or names not understood: regexes, modifiers, single labels,
    /// over-long lines, …
    pub ignored: u64,
}

/// A source went over its entry limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMany;

/// One source being read.
pub struct ListBuilder {
    key: HashKey,
    limit: usize,
    /// The start of a line whose end has not come yet.
    line: Vec<u8>,
    /// The current line is over [`MAX_LINE`]: drop the rest of it.
    skipping: bool,
    scratch: String,
    block: Runs,
    allow: Runs,
    pub stats: ListStats,
}

/// Entries in sorted runs of [`RUN`] (the last may be shorter).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Runs {
    keys: Vec<u64>,
    /// Where each run ends; `keys` past the last end are not sorted yet.
    ends: Vec<usize>,
}

impl Runs {
    /// `n_keys`, `n_ends`, the keys, the ends (little endian): from item
    /// `*at` (0 also writes the counts), at most `n` items; true at the end.
    fn encode_part(&self, out: &mut Vec<u8>, at: &mut usize, n: usize) -> bool {
        if *at == 0 {
            out.extend((self.keys.len() as u32).to_le_bytes());
            out.extend((self.ends.len() as u32).to_le_bytes());
        }
        let end = at.saturating_add(n).min(self.keys.len() + self.ends.len());
        let split = self.keys.len();
        for k in &self.keys[(*at).min(split)..end.min(split)] {
            out.extend(k.to_le_bytes());
        }
        for e in &self.ends[at.saturating_sub(split)..end.saturating_sub(split)] {
            out.extend((*e as u32).to_le_bytes());
        }
        *at = end;
        end == split + self.ends.len()
    }

    /// The inverse of [`Runs::encode`], checked as a finished list is:
    /// every key in a run, the ends rising, each run sorted.
    fn decode(r: &mut Reader<'_>) -> Option<Runs> {
        let (n, n_ends) = (r.u32()? as usize, r.u32()? as usize);
        if n > MAX_ENTRIES || n_ends > n || (n > 0 && n_ends == 0) {
            return None;
        }
        let keys: Vec<u64> = (0..n).map(|_| r.u64()).collect::<Option<_>>()?;
        let ends: Vec<usize> = (0..n_ends).map(|_| r.u32().map(|e| e as usize)).collect::<Option<_>>()?;
        if ends.last().copied().unwrap_or(0) != n {
            return None;
        }
        let mut start = 0;
        for &end in &ends {
            if end <= start || !keys[start..end].is_sorted() {
                return None;
            }
            start = end;
        }
        Some(Runs { keys, ends })
    }

    fn push(&mut self, k: u64) {
        self.keys.push(k);
        let start = self.ends.last().copied().unwrap_or(0);
        if self.keys.len() - start == RUN {
            self.seal();
        }
    }

    /// Sort the entries after the last run into one.
    fn seal(&mut self) {
        let start = self.ends.last().copied().unwrap_or(0);
        if self.keys.len() > start {
            self.keys[start..].sort_unstable();
            self.ends.push(self.keys.len());
        }
    }

    fn runs(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        let starts = core::iter::once(0).chain(self.ends.iter().copied());
        starts.zip(self.ends.iter().copied())
    }
}

/// One line, classified.
enum Line<'a> {
    Comment,
    Ignored,
    One { name: &'a str, sub: bool, allow: bool },
    /// The names after a hosts line's address.
    Hosts(&'a str),
}

fn classify(s: &str) -> Line<'_> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with('!') {
        return Line::Comment;
    }
    fn adblock(r: &str, allow: bool) -> Line<'_> {
        match r.strip_suffix('^') {
            Some(name) => Line::One { name, sub: true, allow },
            None => Line::Ignored,
        }
    }
    if let Some(r) = s.strip_prefix("@@||") {
        return adblock(r, true);
    }
    if let Some(r) = s.strip_prefix("||") {
        return adblock(r, false);
    }
    if let Some(r) = s.strip_prefix("*.") {
        return Line::One { name: r, sub: true, allow: false };
    }
    for p in ["address=/", "local=/", "server=/"] {
        if let Some(r) = s.strip_prefix(p) {
            return match r.split_once('/') {
                // `server=/x/1.2.3.4` forwards x elsewhere: not a block.
                Some((_, after)) if p == "server=/" && !after.is_empty() => Line::Ignored,
                Some((name, _)) => Line::One { name, sub: true, allow: false },
                None => Line::Ignored,
            };
        }
    }
    let body = s.split('#').next().unwrap_or("").trim_end();
    let mut words = body.split_ascii_whitespace();
    let Some(first) = words.next() else {
        return Line::Comment;
    };
    if first.parse::<IpAddr>().is_ok() {
        return Line::Hosts(&body[first.len()..]);
    }
    match words.next() {
        None => Line::One { name: first, sub: false, allow: false },
        Some(_) => Line::Ignored,
    }
}

/// `name` lower-cased into `out`, without a trailing dot: false unless it
/// is a host name of at least two labels (letters, digits, `-`, `_`) whose
/// last label is not all digits (so no address passes as a name).
fn normalize(name: &str, out: &mut String) -> bool {
    let n = name.strip_suffix('.').unwrap_or(name);
    if n.is_empty() || n.len() > 253 {
        return false;
    }
    let mut labels = 0;
    let mut last = "";
    for label in n.split('.') {
        let ok = (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return false;
        }
        labels += 1;
        last = label;
    }
    if labels < 2 || last.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    out.clear();
    out.extend(n.chars().map(|c| c.to_ascii_lowercase()));
    true
}

impl ListBuilder {
    /// At most `limit` entries (block and allow together).
    pub fn new(key: HashKey, limit: usize) -> Self {
        ListBuilder {
            key,
            limit,
            line: Vec::new(),
            skipping: false,
            scratch: String::new(),
            block: Runs::default(),
            allow: Runs::default(),
            stats: ListStats::default(),
        }
    }

    /// Entries so far (duplicates included).
    pub fn len(&self) -> usize {
        self.block.keys.len() + self.allow.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Add `name` (and its subdomains with `sub`) to block, or to allow:
    /// false if it is not a name (counted as ignored).
    pub fn add(&mut self, name: &str, sub: bool, allow: bool) -> Result<bool, TooMany> {
        if !normalize(name, &mut self.scratch) {
            self.stats.ignored += 1;
            return Ok(false);
        }
        if self.len() >= self.limit {
            return Err(TooMany);
        }
        let k = self.key.hash(&self.scratch) | if sub { SUB } else { 0 };
        if allow {
            self.allow.push(k);
            self.stats.allowed += 1;
        } else {
            self.block.push(k);
            self.stats.blocked += 1;
        }
        Ok(true)
    }

    /// The next part of a list's text: lines may be cut anywhere.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<(), TooMany> {
        while let Some(i) = chunk.iter().position(|&b| b == b'\n') {
            let head = &chunk[..i];
            chunk = &chunk[i + 1..];
            if self.skipping || self.line.len() + head.len() > MAX_LINE {
                self.skipping = false;
                self.line.clear();
                self.stats.lines += 1;
                self.stats.ignored += 1;
            } else if self.line.is_empty() {
                self.parse_line(head)?;
            } else {
                let mut line = core::mem::take(&mut self.line);
                line.extend_from_slice(head);
                let r = self.parse_line(&line);
                line.clear();
                self.line = line;
                r?;
            }
        }
        if !self.skipping {
            if self.line.len() + chunk.len() > MAX_LINE {
                self.skipping = true;
                self.line.clear();
            } else {
                self.line.extend_from_slice(chunk);
            }
        }
        Ok(())
    }

    fn parse_line(&mut self, raw: &[u8]) -> Result<(), TooMany> {
        self.stats.lines += 1;
        let Ok(s) = core::str::from_utf8(raw) else {
            self.stats.ignored += 1;
            return Ok(());
        };
        match classify(s) {
            Line::Comment => {}
            Line::Ignored => self.stats.ignored += 1,
            Line::One { name, sub, allow } => {
                self.add(name, sub, allow)?;
            }
            Line::Hosts(names) => {
                let mut any = false;
                for n in names.split_ascii_whitespace() {
                    any = true;
                    // `localhost.localdomain` and the like are the host
                    // itself, not something to block.
                    if n.starts_with("localhost") || n.starts_with("ip6-") {
                        self.stats.ignored += 1;
                        continue;
                    }
                    self.add(n, false, false)?;
                }
                if !any {
                    self.stats.ignored += 1;
                }
            }
        }
        Ok(())
    }

    /// The source, in sorted runs. A last line without a newline counts.
    pub fn finish(mut self) -> Result<List, TooMany> {
        if self.skipping {
            self.stats.lines += 1;
            self.stats.ignored += 1;
        } else if !self.line.is_empty() {
            let line = core::mem::take(&mut self.line);
            self.parse_line(&line)?;
        }
        self.block.seal();
        self.allow.seal();
        Ok(List {
            block: self.block,
            allow: self.allow,
            stats: self.stats,
        })
    }
}

/// One source, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct List {
    block: Runs,
    allow: Runs,
    pub stats: ListStats,
}

/// Little-endian reads that stop at the end (`None`).
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl Reader<'_> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

impl List {
    /// The list as bytes (for `block_saved`): its stats, then its block
    /// and allow entries as sorted runs.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut at = (0, 0);
        while !self.encode_part(out, &mut at, usize::MAX) {}
    }

    /// The same in parts of at most `n` entries; `at` starts at (0, 0).
    /// True at the end.
    pub(crate) fn encode_part(&self, out: &mut Vec<u8>, at: &mut (u8, usize), n: usize) -> bool {
        if *at == (0, 0) {
            let s = &self.stats;
            for v in [s.lines, s.blocked, s.allowed, s.ignored] {
                out.extend(v.to_le_bytes());
            }
        }
        let runs = if at.0 == 0 { &self.block } else { &self.allow };
        if !runs.encode_part(out, &mut at.1, n.max(1)) {
            return false;
        }
        *at = (at.0 + 1, 0);
        at.0 == 2
    }

    /// The inverse of [`List::encode`], all of `bytes`: `None` unless it
    /// is a list as `ListBuilder::finish` makes them (at most
    /// [`MAX_ENTRIES`]).
    pub fn decode(bytes: &[u8]) -> Option<List> {
        let mut r = Reader(bytes);
        let stats = ListStats { lines: r.u64()?, blocked: r.u64()?, allowed: r.u64()?, ignored: r.u64()? };
        let block = Runs::decode(&mut r)?;
        let allow = Runs::decode(&mut r)?;
        if !r.0.is_empty() || block.keys.len() + allow.keys.len() > MAX_ENTRIES {
            return None;
        }
        Some(List { block, allow, stats })
    }

    /// Entries (duplicates included).
    pub fn len(&self) -> usize {
        self.block.keys.len() + self.allow.keys.len()
    }

    /// Bytes its entries take.
    pub fn bytes(&self) -> usize {
        (self.block.keys.capacity() + self.allow.keys.capacity()) * 8
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Sorted entries with the sources holding each.
#[derive(Default)]
struct Table {
    keys: Vec<u64>,
    masks: Vec<u16>,
}

impl Table {
    fn get(&self, k: u64) -> u16 {
        self.keys.binary_search(&k).map_or(0, |i| self.masks[i])
    }
}

/// A [`BlockSet`] being built: the sources' sorted runs merged through a
/// heap, a bounded number of entries per [`SetBuilder::step`].
pub struct SetBuilder {
    key: HashKey,
    sources: Vec<Arc<List>>,
    views: Vec<View>,
    /// Merging the allow entries (after the block entries).
    allow: bool,
    /// Per run: (source, next, end).
    runs: Vec<(usize, usize, usize)>,
    /// (next key, run) of every run not used up.
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    out: Table,
    block: Table,
}

impl SetBuilder {
    /// `sources` (at most [`MAX_SOURCES`]; more are left out) with the views
    /// each applies to; their lists must be built with `key`. The lists are
    /// shared, so the caller can keep them for the next build.
    pub fn new(key: HashKey, mut sources: Vec<(View, Arc<List>)>) -> Self {
        sources.truncate(MAX_SOURCES);
        let mut b = SetBuilder {
            key,
            views: sources.iter().map(|(v, _)| *v).collect(),
            sources: sources.into_iter().map(|(_, l)| l).collect(),
            allow: false,
            runs: Vec::new(),
            heap: BinaryHeap::new(),
            out: Table::default(),
            block: Table::default(),
        };
        b.start();
        b
    }

    /// Set up the merge of the block (or allow) entries.
    fn start(&mut self) {
        self.runs.clear();
        self.heap.clear();
        let mut total = 0;
        for (s, l) in self.sources.iter().enumerate() {
            let r = if self.allow { &l.allow } else { &l.block };
            total += r.keys.len();
            for (start, end) in r.runs() {
                if start < end {
                    self.heap.push(Reverse((r.keys[start], self.runs.len())));
                    self.runs.push((s, start, end));
                }
            }
        }
        self.out = Table {
            keys: Vec::with_capacity(total),
            masks: Vec::with_capacity(total),
        };
    }

    /// Entries still to merge.
    pub fn remaining(&self) -> usize {
        self.runs.iter().map(|&(_, at, end)| end - at).sum::<usize>()
            + if self.allow { 0 } else { self.sources.iter().map(|l| l.allow.keys.len()).sum() }
    }

    /// Merge up to `budget` more entries; the set once it is complete.
    pub fn step(&mut self, budget: usize) -> Option<BlockSet> {
        for _ in 0..budget {
            let Some(Reverse((k, run))) = self.heap.pop() else {
                if self.allow {
                    return Some(self.finish());
                }
                self.block = core::mem::take(&mut self.out);
                self.allow = true;
                self.start();
                continue;
            };
            let (s, at, end) = &mut self.runs[run];
            let bit = 1u16 << *s;
            *at += 1;
            if *at < *end {
                let l = &self.sources[*s];
                let r = if self.allow { &l.allow } else { &l.block };
                self.heap.push(Reverse((r.keys[*at], run)));
            }
            if self.out.keys.last() == Some(&k) {
                *self.out.masks.last_mut().expect("as keys") |= bit;
            } else {
                self.out.keys.push(k);
                self.out.masks.push(bit);
            }
        }
        None
    }

    fn finish(&mut self) -> BlockSet {
        let mut block = core::mem::take(&mut self.block);
        let mut allow = core::mem::take(&mut self.out);
        // Duplicates within and across sources made the capacity too big.
        block.keys.shrink_to_fit();
        block.masks.shrink_to_fit();
        allow.keys.shrink_to_fit();
        allow.masks.shrink_to_fit();
        BlockSet {
            key: self.key,
            block,
            allow,
            views: core::mem::take(&mut self.views),
            stats: self.sources.iter().map(|l| l.stats).collect(),
        }
    }
}

/// Where a blocked name matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    /// The source holding the entry (the first, if several do).
    pub source: usize,
    /// The matched entry is the name from this byte on (0 = the name
    /// itself; else a parent domain).
    pub at: usize,
    /// The entry covers subdomains.
    pub sub: bool,
}

impl Match {
    /// The matched entry: `name` (as given to [`BlockSet::check`], without
    /// a trailing dot) from [`Match::at`].
    pub fn rule<'a>(&self, name: &'a str) -> &'a str {
        name.strip_suffix('.').unwrap_or(name).get(self.at..).unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not blocked for this view.
    Pass,
    /// An entry blocks it, but an allow entry for this view wins.
    Allowed,
    Blocked(Match),
}

/// Every source merged, ready to answer.
pub struct BlockSet {
    key: HashKey,
    block: Table,
    allow: Table,
    /// Per source: the views it applies to.
    views: Vec<View>,
    /// Per source: what it held.
    stats: Vec<ListStats>,
}

impl fmt::Debug for BlockSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockSet")
            .field("block", &self.block.keys.len())
            .field("allow", &self.allow.keys.len())
            .field("sources", &self.views.len())
            .finish()
    }
}

impl BlockSet {
    /// `sources` merged at once (see [`SetBuilder`] for the same in steps).
    pub fn new(key: HashKey, sources: Vec<(View, List)>) -> Self {
        let mut b = SetBuilder::new(key, sources.into_iter().map(|(v, l)| (v, Arc::new(l))).collect());
        loop {
            if let Some(s) = b.step(usize::MAX) {
                return s;
            }
        }
    }

    /// Distinct entries to block (all sources).
    pub fn blocked_len(&self) -> usize {
        self.block.keys.len()
    }

    /// Distinct entries to allow.
    pub fn allowed_len(&self) -> usize {
        self.allow.keys.len()
    }

    /// Bytes the entries take.
    pub fn bytes(&self) -> usize {
        (self.block.keys.capacity() + self.allow.keys.capacity()) * 8
            + (self.block.masks.capacity() + self.allow.masks.capacity()) * 2
    }

    /// Per source: what it held.
    pub fn source_stats(&self) -> &[ListStats] {
        &self.stats
    }

    /// Some source applies to `view` (blocking is on there).
    pub fn applies(&self, view: View) -> bool {
        self.views.iter().any(|v| v.overlaps(view))
    }

    fn mask_for(&self, view: View) -> u16 {
        self.views
            .iter()
            .enumerate()
            .filter(|(_, v)| v.overlaps(view))
            .fold(0, |m, (i, _)| m | 1 << i)
    }

    /// Whether `name` is blocked for `view`: the name itself (exact or
    /// with subdomains), then each parent of at least two labels (with
    /// subdomains); the most specific entry is reported. An allow entry
    /// for the view anywhere on the way wins.
    pub fn check(&self, name: &str, view: View) -> Verdict {
        match self.scan(name, view) {
            (None, _) => Verdict::Pass,
            (Some(_), true) => Verdict::Allowed,
            (Some(m), false) => Verdict::Blocked(m),
        }
    }

    /// Whether an answer for `name` is blocked for `view` because of where
    /// its CNAMEs lead (`targets`): the first blocked target. An allow entry
    /// for `name` itself, or for the target, wins.
    pub fn check_cnames<'a>(&self, name: &str, targets: &'a [String], view: View) -> Option<(&'a str, Match)> {
        if targets.is_empty() || self.scan(name, view).1 {
            return None;
        }
        targets.iter().find_map(|t| match self.check(t, view) {
            Verdict::Blocked(m) => Some((t.as_str(), m)),
            _ => None,
        })
    }

    /// The most specific entry that blocks `name` for `view`, and whether
    /// an allow entry covers it.
    fn scan(&self, name: &str, view: View) -> (Option<Match>, bool) {
        let mask = self.mask_for(view);
        if mask == 0 {
            return (None, false);
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        let lower;
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = name.to_ascii_lowercase();
            lower.as_str()
        } else {
            name
        };
        let mut blocked = None;
        let mut allowed = false;
        let mut at = 0;
        while let Some(dot) = name[at..].find('.') {
            let h = self.key.hash(&name[at..]);
            let exact = (at == 0).then_some(h);
            for k in exact.into_iter().chain([h | SUB]) {
                allowed |= self.allow.get(k) & mask != 0;
                let m = self.block.get(k) & mask;
                if blocked.is_none() && m != 0 {
                    blocked = Some(Match {
                        source: m.trailing_zeros() as usize,
                        at,
                        sub: k & SUB != 0,
                    });
                }
            }
            at += dot + 1;
        }
        (blocked, allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const KEY: HashKey = HashKey([7; 16]);
    const LAN: View = View::network(0);
    const GUEST: View = View::network(1);

    fn list(text: &str) -> List {
        let mut b = ListBuilder::new(KEY, MAX_ENTRIES);
        b.feed(text.as_bytes()).unwrap();
        b.finish().unwrap()
    }

    fn set(sources: Vec<(View, &str)>) -> BlockSet {
        BlockSet::new(KEY, sources.into_iter().map(|(v, t)| (v, list(t))).collect())
    }

    fn blocked(s: &BlockSet, name: &str, view: View) -> Option<(usize, &'static str)> {
        match s.check(name, view) {
            Verdict::Blocked(m) => Some((m.source, if m.sub { "sub" } else { "exact" })),
            _ => None,
        }
    }

    #[test]
    fn formats() {
        let text = "# hosts\n0.0.0.0 ads.example.com tracker.example.net # two\n127.0.0.1 localhost\n\
                    :: v6.example.org\nplain.example\n*.wild.example\n||adb.example^\n\
                    address=/dnsm.example/0.0.0.0\nlocal=/loc.example/\nserver=/srv.example/\n\
                    server=/fwd.example/1.1.1.1\n! adblock comment\n||mod.example^$important\n\
                    /regex.*/\nsingle\n0.0.0.0 0.0.0.0\n@@||ok.adb.example^\n\n";
        let l = list(text);
        assert_eq!(l.stats.blocked, 9);
        assert_eq!(l.stats.allowed, 1);
        // localhost, server= with an address, $modifier, regex, single
        // label, an address as a name.
        assert_eq!(l.stats.ignored, 6);
        assert_eq!(l.stats.lines, 18);
        let s = BlockSet::new(KEY, vec![(LAN, l)]);
        for (name, how) in [
            ("ads.example.com", "exact"),
            ("tracker.example.net", "exact"),
            ("v6.example.org", "exact"),
            ("plain.example", "exact"),
            ("x.wild.example", "sub"),
            ("wild.example", "sub"),
            ("a.b.adb.example", "sub"),
            ("dnsm.example", "sub"),
            ("x.loc.example", "sub"),
            ("srv.example", "sub"),
        ] {
            assert_eq!(blocked(&s, name, LAN), Some((0, how)), "{name}");
        }
        // Hosts and plain entries are exact: their subdomains pass.
        for name in ["x.ads.example.com", "x.plain.example", "fwd.example", "mod.example", "example.com"] {
            assert_eq!(s.check(name, LAN), Verdict::Pass, "{name}");
        }
        assert_eq!(s.check("ok.adb.example", LAN), Verdict::Allowed);
        assert_eq!(s.check("x.ok.adb.example", LAN), Verdict::Allowed);
    }

    #[test]
    fn chunks_anywhere_give_the_same_list() {
        let text = b"0.0.0.0 a.example b.example\r\n||c.example^\n*.d.example\ne.example";
        let whole = list(core::str::from_utf8(text).unwrap());
        for size in 1..text.len() {
            let mut b = ListBuilder::new(KEY, MAX_ENTRIES);
            for c in text.chunks(size) {
                b.feed(c).unwrap();
            }
            let l = b.finish().unwrap();
            assert_eq!(l, whole, "chunks of {size}");
        }
        assert_eq!(whole.stats.blocked, 5);
    }

    #[test]
    fn long_lines_are_skipped_whole() {
        let mut text = alloc::string::String::from("a.example\n");
        text.push_str(&"x".repeat(MAX_LINE + 10));
        text.push_str(".example\nb.example\n");
        let mut b = ListBuilder::new(KEY, MAX_ENTRIES);
        for c in text.as_bytes().chunks(100) {
            b.feed(c).unwrap();
        }
        let l = b.finish().unwrap();
        assert_eq!((l.stats.blocked, l.stats.ignored, l.stats.lines), (2, 1, 3));
    }

    #[test]
    fn names_are_checked_and_lower_cased() {
        let s = set(vec![(LAN, "Ads.Example.COM.\nbad..example\n-x-.example\nunder_score.example\n")]);
        assert!(blocked(&s, "ads.example.com", LAN).is_some());
        assert!(blocked(&s, "ADS.example.com.", LAN).is_some());
        assert!(blocked(&s, "under_score.example", LAN).is_some());
        assert!(blocked(&s, "-x-.example", LAN).is_some());
        assert_eq!(s.source_stats()[0].ignored, 1);
    }

    #[test]
    fn the_most_specific_entry_is_reported() {
        let s = set(vec![(LAN, "*.example.com\nads.example.com\n")]);
        let Verdict::Blocked(m) = s.check("ads.example.com", LAN) else { panic!() };
        assert_eq!((m.rule("ads.example.com"), m.sub), ("ads.example.com", false));
        let Verdict::Blocked(m) = s.check("x.ads.example.com.", LAN) else { panic!() };
        assert_eq!((m.rule("x.ads.example.com."), m.sub), ("example.com", true));
        // A single label is never looked up (no single-label entries).
        assert_eq!(s.check("com", LAN), Verdict::Pass);
    }

    #[test]
    fn views_and_sources() {
        let s = set(vec![
            (LAN.union(GUEST), "both.example\n"),
            (GUEST, "guest.example\n@@||both.example^\n"),
        ]);
        assert_eq!(blocked(&s, "both.example", LAN), Some((0, "exact")));
        assert_eq!(s.check("both.example", GUEST), Verdict::Allowed);
        assert_eq!(s.check("guest.example", LAN), Verdict::Pass);
        assert_eq!(blocked(&s, "guest.example", GUEST), Some((1, "exact")));
        assert!(s.applies(GUEST) && !s.applies(View::network(2)) && !s.applies(View::ROUTER));
        assert_eq!(s.check("both.example", View::ROUTER), Verdict::Pass);
        assert_eq!((s.blocked_len(), s.allowed_len()), (2, 1));
    }

    #[test]
    fn duplicates_across_sources_merge() {
        let s = set(vec![(LAN, "a.example\nb.example\n"), (GUEST, "b.example\nc.example\n")]);
        assert_eq!(s.blocked_len(), 3);
        assert_eq!(blocked(&s, "b.example", GUEST), Some((1, "exact")));
        assert_eq!(blocked(&s, "b.example", LAN), Some((0, "exact")));
    }

    #[test]
    fn the_limit_holds() {
        let mut b = ListBuilder::new(KEY, 2);
        assert_eq!(b.feed(b"a.example\nb.example\nc.example\n"), Err(TooMany));
        let mut b = ListBuilder::new(KEY, 2);
        assert_eq!(b.add("a.example", true, false), Ok(true));
        assert_eq!(b.add("nope", true, false), Ok(false));
        assert_eq!(b.add("b.example", true, true), Ok(true));
        assert_eq!(b.add("c.example", true, false), Err(TooMany));
    }

    #[test]
    fn runs_merge_in_steps_like_at_once() {
        // Several runs per list, duplicates within and across lists.
        let n = RUN * 2 + 100;
        let mut a = ListBuilder::new(KEY, MAX_ENTRIES);
        let mut b = ListBuilder::new(KEY, MAX_ENTRIES);
        for i in 0..n {
            // a: n<i>, subdomains for every third, every 50th allowed.
            a.add(&alloc::format!("n{i}.example"), i % 3 == 0, i % 50 == 0).unwrap();
            // b: the even ones, exact.
            b.add(&alloc::format!("n{}.example", i * 2), false, false).unwrap();
        }
        a.add("n4.example", false, false).unwrap();
        let (a, b) = (Arc::new(a.finish().unwrap()), Arc::new(b.finish().unwrap()));
        assert!(a.block.ends.len() >= 2 && b.block.ends.len() >= 3);
        let both = LAN.union(GUEST);
        let mut sb = SetBuilder::new(KEY, vec![(LAN, a.clone()), (both, b.clone())]);
        let mut steps = 0;
        let stepped = loop {
            steps += 1;
            if let Some(s) = sb.step(1000) {
                break s;
            }
            assert!(sb.remaining() > 0);
        };
        assert!(steps > 30, "{steps}");
        let whole = BlockSet::new(KEY, vec![(LAN, (*a).clone()), (both, (*b).clone())]);
        assert_eq!(stepped.block.keys, whole.block.keys);
        assert_eq!(stepped.block.masks, whole.block.masks);
        assert_eq!(stepped.allow.keys, whole.allow.keys);
        assert!(stepped.block.keys.windows(2).all(|w| w[0] < w[1]));
        // Every distinct entry once.
        let mut distinct: Vec<u64> = a.block.keys.iter().chain(&b.block.keys).copied().collect();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(stepped.blocked_len(), distinct.len());
        assert_eq!(blocked(&stepped, "n4.example", LAN), Some((0, "exact")));
        assert_eq!(blocked(&stepped, "n4.example", GUEST), Some((1, "exact")));
        assert_eq!(stepped.check("x.n4.example", LAN), Verdict::Pass);
        assert_eq!(blocked(&stepped, "x.n3.example", LAN), Some((0, "sub")));
        // a allows n100 for LAN; b blocks it for both.
        assert_eq!(stepped.check("n100.example", LAN), Verdict::Allowed);
        assert_eq!(blocked(&stepped, "n100.example", GUEST), Some((1, "exact")));
    }

    #[test]
    fn a_different_key_matches_nothing() {
        let l = list("a.example\n");
        let s = BlockSet::new(HashKey([8; 16]), vec![(LAN, l)]);
        assert_eq!(s.check("a.example", LAN), Verdict::Pass);
    }
}
