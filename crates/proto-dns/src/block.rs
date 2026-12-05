//! DNS blocking (docs/dns-blocklists.md §3): names to block, from the
//! config's `allow` / `deny` and from blocklists in the formats they come
//! in, kept as keyed 64-bit hashes.
//!
//! - [`ListBuilder`]: one source (a list's text fed in chunks of any size,
//!   or names added one by one) into a sorted [`List`].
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
use alloc::string::String;
use alloc::vec::Vec;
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

/// The entry bit "and its subdomains".
const SUB: u64 = 1;

/// The key of the entries' hash: random per boot.
#[derive(Clone, Copy)]
pub struct HashKey([u8; 16]);

impl HashKey {
    pub fn new(bytes: [u8; 16]) -> Self {
        HashKey(bytes)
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
    block: Vec<u64>,
    allow: Vec<u64>,
    pub stats: ListStats,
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
            block: Vec::new(),
            allow: Vec::new(),
            stats: ListStats::default(),
        }
    }

    /// Entries so far.
    pub fn len(&self) -> usize {
        self.block.len() + self.allow.len()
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

    /// The source, sorted. A last line without a newline counts.
    pub fn finish(mut self) -> Result<List, TooMany> {
        if self.skipping {
            self.stats.lines += 1;
            self.stats.ignored += 1;
        } else if !self.line.is_empty() {
            let line = core::mem::take(&mut self.line);
            self.parse_line(&line)?;
        }
        self.block.sort_unstable();
        self.block.dedup();
        self.allow.sort_unstable();
        self.allow.dedup();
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
    block: Vec<u64>,
    allow: Vec<u64>,
    pub stats: ListStats,
}

impl List {
    /// Distinct entries.
    pub fn len(&self) -> usize {
        self.block.len() + self.allow.len()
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
    /// Sorted lists merged: one entry per key, the sources' bits OR-ed.
    fn merge(lists: &[&[u64]]) -> Table {
        let total = lists.iter().map(|l| l.len()).sum();
        let mut t = Table {
            keys: Vec::with_capacity(total),
            masks: Vec::with_capacity(total),
        };
        let mut at: Vec<usize> = alloc::vec![0; lists.len()];
        while let Some(min) = lists.iter().zip(&at).filter_map(|(l, &i)| l.get(i)).min().copied() {
            let mut mask = 0u16;
            for (s, l) in lists.iter().enumerate() {
                if l.get(at[s]) == Some(&min) {
                    mask |= 1 << s;
                    at[s] += 1;
                }
            }
            t.keys.push(min);
            t.masks.push(mask);
        }
        t
    }

    fn get(&self, k: u64) -> u16 {
        self.keys.binary_search(&k).map_or(0, |i| self.masks[i])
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
    /// `sources` (at most [`MAX_SOURCES`]; more are left out) with the views
    /// each applies to; their lists must be built with `key`.
    pub fn new(key: HashKey, mut sources: Vec<(View, List)>) -> Self {
        sources.truncate(MAX_SOURCES);
        let block: Vec<&[u64]> = sources.iter().map(|(_, l)| l.block.as_slice()).collect();
        let allow: Vec<&[u64]> = sources.iter().map(|(_, l)| l.allow.as_slice()).collect();
        BlockSet {
            key,
            block: Table::merge(&block),
            allow: Table::merge(&allow),
            views: sources.iter().map(|(v, _)| *v).collect(),
            stats: sources.iter().map(|(_, l)| l.stats).collect(),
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
        let mask = self.mask_for(view);
        if mask == 0 {
            return Verdict::Pass;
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
        match (blocked, allowed) {
            (None, _) => Verdict::Pass,
            (Some(_), true) => Verdict::Allowed,
            (Some(m), false) => Verdict::Blocked(m),
        }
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
            assert_eq!((l.block.clone(), l.stats), (whole.block.clone(), whole.stats), "chunks of {size}");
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
    fn a_different_key_matches_nothing() {
        let l = list("a.example\n");
        let s = BlockSet::new(HashKey([8; 16]), vec![(LAN, l)]);
        assert_eq!(s.check("a.example", LAN), Verdict::Pass);
    }
}
