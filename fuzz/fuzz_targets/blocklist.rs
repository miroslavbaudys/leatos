//! Blocklists (`crates/proto-dns` `block`): any list text, from a list
//! server the internet controls, cut into chunks anywhere, and any names
//! to check. Checks: the chunks give the same list as the whole text (or
//! both go over the limit); a match's rule is a suffix of the name at a
//! label boundary; a source never blocks outside its views; a name the
//! builder takes is found again by `check` (exact) whatever its case or
//! trailing dot.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use proto_dns::block::{BlockSet, HashKey, List, ListBuilder, TooMany, Verdict};
use proto_dns::zone::View;

#[derive(Arbitrary, Debug)]
struct Input {
    text: Vec<u8>,
    cuts: Vec<u16>,
    names: Vec<String>,
    limit: u16,
}

fn build(key: HashKey, limit: usize, parts: &[&[u8]]) -> Result<List, TooMany> {
    let mut b = ListBuilder::new(key, limit);
    for p in parts {
        b.feed(p)?;
    }
    b.finish()
}

fuzz_target!(|i: Input| {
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
