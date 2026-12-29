//! Blocklists (`crates/proto-dns` `block`): any list text, from a list
//! server the internet controls, cut into chunks anywhere, and any names
//! to check. Checks: the chunks give the same list as the whole text (or
//! both go over the limit); a match's rule is a suffix of the name at a
//! label boundary; a source never blocks outside its views; a name the
//! builder takes is found again by `check` (exact) whatever its case or
//! trailing dot; the merge in steps of any size (`SetBuilder`) gives the
//! same verdicts and sizes as at once. The saved set
//! (`block_saved`): any bytes decode without a panic, and a set that
//! decodes is one encode gives back byte for byte (and a list that does
//! is the same once merged); a list built here survives a round trip.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use proto_dns::block::{BlockSet, HashKey, List, ListBuilder, SetBuilder, TooMany, Verdict};
use proto_dns::block_saved::{Encoder, SaveList, SavedSet, decode, encode};
use std::sync::Arc;
use proto_dns::zone::View;

#[derive(Arbitrary, Debug)]
struct Input {
    /// Bytes as a saved set's payload (a record from the disk).
    saved: Vec<u8>,
    text: Vec<u8>,
    cuts: Vec<u16>,
    names: Vec<String>,
    limit: u16,
    step: u8,
}

fn build(key: HashKey, limit: usize, parts: &[&[u8]]) -> Result<List, TooMany> {
    let mut b = ListBuilder::new(key, limit);
    for p in parts {
        b.feed(p)?;
    }
    b.finish()
}

fn reencode(s: &SavedSet) -> Vec<u8> {
    let lists: Vec<SaveList> = s
        .lists
        .iter()
        .map(|l| SaveList {
            url: l.url.clone(),
            etag: l.etag.clone(),
            last_modified: l.last_modified.clone(),
            fetched_unix: l.fetched_unix,
            bytes: l.bytes,
            list: Arc::new(l.list.clone()),
        })
        .collect();
    encode(&s.key, lists)
}

fuzz_target!(|i: Input| {
    // Any payload: no panic; what decodes encodes back to the same bytes,
    // and its lists merge into a set.
    if let Some(s) = decode(&i.saved) {
        assert_eq!(reencode(&s), i.saved);
        let v: Vec<_> = s.lists.iter().map(|l| (View(1), l.list.clone())).collect();
        let _ = BlockSet::new(s.key, v);
    }
    let key = HashKey::new([1; 16]);
    let text = &i.text[..i.text.len().min(64 * 1024)];
    let limit = usize::from(i.limit) + 1;
    let whole = build(key, limit, &[text]);
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut at = 0;
    for &c in i.cuts.iter().take(64) {
        let end = (at + usize::from(c)).min(text.len());
        parts.push(&text[at..end]);
        at = end;
    }
    parts.push(&text[at..]);
    let chunked = build(key, limit, &parts);
    assert_eq!(whole, chunked, "chunks {:?}", parts.iter().map(|p| p.len()).collect::<Vec<_>>());
    let Ok(list) = whole else { return };
    assert!(list.len() <= limit);
    // The list saved and read back.
    let one = || SaveList { url: "https://l/".into(), etag: Some("e".into()), last_modified: None, fetched_unix: 1, bytes: 2, list: Arc::new(list.clone()) };
    let p = encode(&key, vec![one()]);
    // Written in parts of any size: the same bytes.
    let mut e = Encoder::new(&key, vec![one()]);
    let parts = loop {
        if let Some(q) = e.step(usize::from(i.step)) {
            break q;
        }
    };
    assert_eq!(parts, p);
    let back = decode(&p).expect("a saved list reads back");
    assert_eq!((back.key, &back.lists[0].list), (key, &list));
    // A second source from the names (overlapping the list where they
    // agree), merged in steps of any size: as at once.
    let mut b = ListBuilder::new(key, 64);
    for (k, n) in i.names.iter().take(16).enumerate() {
        let _ = b.add(n, k % 2 == 0, k % 5 == 4);
    }
    let names = b.finish().unwrap();
    let at_once = BlockSet::new(key, vec![(View(0b01), list.clone()), (View(0b11), names.clone())]);
    let mut sb = SetBuilder::new(key, vec![(View(0b01), Arc::new(list.clone())), (View(0b11), Arc::new(names))]);
    let stepped = loop {
        if let Some(s) = sb.step(usize::from(i.step) + 1) {
            break s;
        }
    };
    assert_eq!((stepped.blocked_len(), stepped.allowed_len()), (at_once.blocked_len(), at_once.allowed_len()));
    for name in i.names.iter().take(16) {
        for v in [View(0b01), View(0b10)] {
            assert_eq!(stepped.check(name, v), at_once.check(name, v), "{name}");
        }
    }
    let set = BlockSet::new(key, vec![(View(0b01), list)]);
    for name in i.names.iter().take(16) {
        if let Verdict::Blocked(m) = set.check(name, View(0b01)) {
            let n = name.strip_suffix('.').unwrap_or(name);
            let rule = m.rule(name);
            assert!(n.ends_with(rule) && (m.at == 0 || n.as_bytes()[m.at - 1] == b'.'));
        }
        assert_eq!(set.check(name, View(0b10)), Verdict::Pass);
        assert_eq!(set.check(name, View::ROUTER), Verdict::Pass);
        // A name taken is found again, as given, upper-cased, with a dot.
        let mut b = ListBuilder::new(key, 1);
        if b.add(name, false, false) == Ok(true) {
            let one = BlockSet::new(key, vec![(View(1), b.finish().unwrap())]);
            let n = name.strip_suffix('.').unwrap_or(name);
            for form in [name.clone(), n.to_ascii_uppercase(), format!("{n}.")] {
                assert!(matches!(one.check(&form, View(1)), Verdict::Blocked(m) if m.at == 0 && !m.sub), "{form}");
            }
        }
    }
});
