//! Patches between two JSON documents of the same shape, for the management page's event
//! stream (`GET /api/events`, docs/web-ui.md §6 step 7): each line after the first carries only
//! what changed since the line before.
//!
//! A patch is a JSON object: every member whose value changed, with its new value; where both
//! values are objects with the same member names, a patch of those instead (applied member by
//! member); arrays and other values are replaced whole. Nothing is ever removed, so a `null` in
//! a patch is a value like any other. [`diff`] gives `None` when the two documents' members
//! differ anywhere it would recurse (a member added or gone): the caller then sends the whole
//! document. [`apply`] does what the page does with a patch (tests, fuzzing).
//!
//! The parser is for the router's own output: it finds the extent of each value and compares
//! values as text, so two documents that differ only in spacing or number spelling differ. It
//! refuses what is not JSON (`None`), and nesting beyond [`MAX_DEPTH`].

use alloc::string::String;
use alloc::vec::Vec;

/// Deepest nesting accepted.
pub const MAX_DEPTH: usize = 32;

/// One value: its text, and for an object its members (name text with quotes, value).
struct Value<'a> {
    text: &'a str,
    members: Option<Vec<(&'a str, Value<'a>)>>,
}

struct Scan<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

impl<'a> Scan<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        self.ws();
        (self.b.get(self.i) == Some(&c)).then(|| self.i += 1)
    }

    fn string(&mut self) -> Option<&'a str> {
        self.ws();
        let start = self.i;
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        loop {
            match *self.b.get(self.i)? {
                b'"' => break,
                b'\\' => self.i += 2,
                c if c < 0x20 => return None,
                _ => self.i += 1,
            }
        }
        self.i += 1;
        self.s.get(start..self.i)
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        let start = self.i;
        let mut members = None;
        match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                if self.eat(b'}').is_none() {
                    loop {
                        let k = self.string()?;
                        self.eat(b':')?;
                        let v = self.value(depth + 1)?;
                        // A name twice: which one a patch means is unclear.
                        if m.iter().any(|(j, _)| *j == k) {
                            return None;
                        }
                        m.push((k, v));
                        if self.eat(b',').is_none() {
                            self.eat(b'}')?;
                            break;
                        }
                    }
                }
                members = Some(m);
            }
            b'[' => {
                self.i += 1;
                if self.eat(b']').is_none() {
                    loop {
                        self.value(depth + 1)?;
                        if self.eat(b',').is_none() {
                            self.eat(b']')?;
                            break;
                        }
                    }
                }
            }
            b'"' => {
                self.string()?;
            }
            _ => {
                // A number or a literal: up to the next delimiter.
                while self.i < self.b.len()
                    && !matches!(self.b[self.i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    self.i += 1;
                }
                let t = &self.s[start..self.i];
                if !(is_number(t) || matches!(t, "true" | "false" | "null")) {
                    return None;
                }
            }
        }
        Some(Value { text: self.s.get(start..self.i)?, members })
    }
}

/// RFC 8259 §6: `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`.
fn is_number(t: &str) -> bool {
    let b = t.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let digits = |i: &mut usize| {
        let s = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i - s
    };
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(c) if c.is_ascii_digit() => {
            digits(&mut i);
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if digits(&mut i) == 0 {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if digits(&mut i) == 0 {
            return false;
        }
    }
    i == b.len()
}

fn parse(s: &str) -> Option<Value<'_>> {
    let mut sc = Scan { s, b: s.as_bytes(), i: 0 };
    let v = sc.value(0)?;
    sc.ws();
    (sc.i == sc.b.len()).then_some(v)
}

fn same_names(a: &[(&str, Value)], b: &[(&str, Value)]) -> bool {
    a.len() == b.len() && b.iter().all(|(k, _)| a.iter().any(|(j, _)| j == k))
}

/// Appends the patch from `old` to `new` (both objects with the same names) to `out`.
/// `None`: the names differ somewhere below.
fn diff_into(old: &[(&str, Value)], new: &[(&str, Value)], out: &mut String) -> Option<()> {
    out.push('{');
    let mut first = true;
    for (k, nv) in new {
        let (_, ov) = old.iter().find(|(j, _)| j == k)?;
        if ov.text == nv.text {
            continue;
        }
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(k);
        out.push(':');
        match (&ov.members, &nv.members) {
            (Some(om), Some(nm)) => {
                if !same_names(om, nm) {
                    return None;
                }
                diff_into(om, nm, out)?;
            }
            _ => out.push_str(nv.text),
        }
    }
    out.push('}');
    Some(())
}

/// The patch that turns `old` into `new`: `{}` if they are the same. `None` if either is not a
/// JSON object, or their member names differ where the patch would describe them.
pub fn diff(old: &str, new: &str) -> Option<String> {
    let (o, n) = (parse(old)?, parse(new)?);
    let (om, nm) = (o.members.as_ref()?, n.members.as_ref()?);
    if !same_names(om, nm) {
        return None;
    }
    let mut out = String::new();
    diff_into(om, nm, &mut out)?;
    Some(out)
}

fn apply_into(doc: &[(&str, Value)], patch: &[(&str, Value)], out: &mut String) {
    out.push('{');
    let mut names: Vec<&str> = doc.iter().map(|(k, _)| *k).collect();
    names.extend(patch.iter().map(|(k, _)| *k).filter(|k| !doc.iter().any(|(j, _)| j == k)));
    for (n, k) in names.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push(':');
        let d = doc.iter().find(|(j, _)| j == k).map(|(_, v)| v);
        match (d, patch.iter().find(|(j, _)| j == k).map(|(_, v)| v)) {
            (Some(Value { members: Some(dm), .. }), Some(Value { members: Some(pm), .. })) => apply_into(dm, pm, out),
            (_, Some(p)) => out.push_str(p.text),
            (Some(d), None) => out.push_str(d.text),
            (None, None) => {}
        }
    }
    out.push('}');
}

/// `doc` with `patch` applied, as the page applies it. `None` if either is not a JSON object.
pub fn apply(doc: &str, patch: &str) -> Option<String> {
    let (d, p) = (parse(doc)?, parse(patch)?);
    let mut out = String::new();
    apply_into(d.members.as_ref()?, p.members.as_ref()?, &mut out);
    Some(out)
}

fn canon_into(v: &Value, out: &mut String) {
    match &v.members {
        Some(m) => {
            let mut m: Vec<&(&str, Value)> = m.iter().collect();
            m.sort_by_key(|(k, _)| *k);
            out.push('{');
            for (n, (k, v)) in m.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(k);
                out.push(':');
                canon_into(v, out);
            }
            out.push('}');
        }
        // Arrays and scalars are compared as text: the same text in, the same out.
        None => out.push_str(v.text),
    }
}

/// `s` with every object's members sorted by name (only objects are rewritten): two documents
/// with equal canonical forms mean the same. `None` if `s` is not JSON.
pub fn canonical(s: &str) -> Option<String> {
    let v = parse(s)?;
    let mut out = String::new();
    canon_into(&v, &mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(old: &str, new: &str) -> String {
        let p = diff(old, new).expect("diff");
        assert_eq!(canonical(&apply(old, &p).unwrap()), canonical(new), "patch {p}");
        p
    }

    #[test]
    fn only_what_changed() {
        let old = r#"{"a":1,"b":{"x":[1,2],"y":"s","z":null},"c":[{"q":1}],"d":true}"#;
        let new = r#"{"a":1,"b":{"x":[1,2],"y":"t","z":null},"c":[{"q":2}],"d":true}"#;
        assert_eq!(roundtrip(old, new), r#"{"b":{"y":"t"},"c":[{"q":2}]}"#);
        assert_eq!(roundtrip(old, old), "{}");
    }

    #[test]
    fn null_is_a_value() {
        assert_eq!(roundtrip(r#"{"t":{"c":1}}"#, r#"{"t":null}"#), r#"{"t":null}"#);
        assert_eq!(roundtrip(r#"{"t":null}"#, r#"{"t":{"c":1}}"#), r#"{"t":{"c":1}}"#);
        assert_eq!(roundtrip(r#"{"t":{"c":1,"d":2}}"#, r#"{"t":{"c":null,"d":2}}"#), r#"{"t":{"c":null}}"#);
    }

    #[test]
    fn names_changed_means_whole() {
        assert_eq!(diff(r#"{"a":1}"#, r#"{"a":1,"b":2}"#), None);
        assert_eq!(diff(r#"{"a":{"x":1}}"#, r#"{"a":{"y":1}}"#), None);
        // Inside an array: replaced whole, no recursion.
        assert_eq!(roundtrip(r#"{"a":[{"x":1}]}"#, r#"{"a":[{"y":1}]}"#), r#"{"a":[{"y":1}]}"#);
        // Unchanged members below may have any names.
        assert_eq!(roundtrip(r#"{"a":{"x":1},"b":2}"#, r#"{"b":3,"a":{"x":1}}"#), r#"{"b":3}"#);
    }

    #[test]
    fn strings_and_spacing() {
        let old = r#"{ "s" : "a\"},]{" , "n" : -1.5e3 }"#;
        let new = r#"{"s":"a\"},]{","n":-1.5e4}"#;
        assert_eq!(roundtrip(old, new), r#"{"n":-1.5e4}"#);
    }

    #[test]
    fn refuses_what_is_not_json() {
        for bad in ["", "[1]", "{", r#"{"a":}"#, r#"{"a":eee}"#, r#"{"a":01}"#, r#"{"a":1.}"#, r#"{"a":1,"a":2}"#, r#"{"a":1,}"#, r#"{"a" 1}"#, r#"{"a":tru}"#, r#"{"a":"x}"#, r#"{"a":1}x"#, "{\"a\":\"\u{1}\"}"] {
            assert_eq!(diff(bad, r#"{"a":1}"#), None, "{bad:?}");
        }
        let deep = "{\"a\":".repeat(MAX_DEPTH + 2) + "1" + &"}".repeat(MAX_DEPTH + 2);
        assert_eq!(canonical(&deep), None);
    }
}
