//! Patches between two JSON documents of the same shape, for the management page's event
//! stream (`GET /api/events`, docs/web-ui.md §6 step 7): each line after the first carries only
//! what changed since the line before.
//!
//! A patch is a JSON object: every member whose value changed, with its new value. Where both
//! values are objects with the same member names, a patch of those instead (applied member by
//! member). Where both are arrays of the same length, a patch of their items if that is shorter
//! than the new array: an object whose names are item indexes (`{"3":…}`), each with the item's
//! patch or new value; applied to an array, an object patches items. Other values, and arrays
//! that changed length, are replaced whole. Nothing is ever removed, so a `null` in a patch is a
//! value like any other. [`diff`] gives `None` where a patch could not say it (member names
//! added or gone, an array becoming an object): the caller then sends the whole document.
//! [`apply`] does what the page does with a patch (tests, fuzzing).
//!
//! The parser is for the router's own output: it finds the extent of each value and compares
//! values as text, so two documents that differ only in spacing or number spelling differ. It
//! refuses what is not JSON (`None`), and nesting beyond [`MAX_DEPTH`].

use alloc::string::String;
use alloc::vec::Vec;

/// Deepest nesting accepted.
pub const MAX_DEPTH: usize = 32;

/// One value: its text; for an object its members (name text with quotes, value), for an
/// array its items.
struct Value<'a> {
    text: &'a str,
    members: Option<Vec<(&'a str, Value<'a>)>>,
    items: Option<Vec<Value<'a>>>,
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
        let (mut members, mut items) = (None, None);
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
                let mut v = Vec::new();
                if self.eat(b']').is_none() {
                    loop {
                        v.push(self.value(depth + 1)?);
                        if self.eat(b',').is_none() {
                            self.eat(b']')?;
                            break;
                        }
                    }
                }
                items = Some(v);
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
        Some(Value { text: self.s.get(start..self.i)?, members, items })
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

/// The patch from `old` to `new`, `Ok(None)` if they are the same; `Err` if no patch can say it
/// (an object whose names changed, an array becoming an object).
fn patch(old: &Value, new: &Value) -> Result<Option<String>, ()> {
    if old.text == new.text {
        return Ok(None);
    }
    match (&old.members, &new.members, &old.items, &new.items) {
        (Some(om), Some(nm), _, _) => {
            if !same_names(om, nm) {
                return Err(());
            }
            let mut out = String::from("{");
            for (k, nv) in nm {
                let (_, ov) = om.iter().find(|(j, _)| j == k).ok_or(())?;
                if let Some(p) = patch(ov, nv)? {
                    if out.len() > 1 {
                        out.push(',');
                    }
                    out.push_str(k);
                    out.push(':');
                    out.push_str(&p);
                }
            }
            out.push('}');
            Ok(Some(out))
        }
        // An object where an array was would read as a patch of its items.
        (None, Some(_), Some(_), None) => Err(()),
        (_, _, Some(oi), Some(ni)) if oi.len() == ni.len() => {
            // Item by item, if that says it shorter; an item no patch can say: whole.
            let mut out = String::from("{");
            for (n, (o, v)) in oi.iter().zip(ni).enumerate() {
                match patch(o, v) {
                    Ok(None) => {}
                    Ok(Some(p)) => {
                        if out.len() > 1 {
                            out.push(',');
                        }
                        out.push_str(&alloc::format!("\"{n}\":{p}"));
                    }
                    Err(()) => return Ok(Some(String::from(new.text))),
                }
                if out.len() >= new.text.len() {
                    return Ok(Some(String::from(new.text)));
                }
            }
            out.push('}');
            Ok(Some(out))
        }
        _ => Ok(Some(String::from(new.text))),
    }
}

/// The patch that turns `old` into `new`: `{}` if they are the same. `None` if either is not a
/// JSON object, or no patch can say the change (see the module's description).
pub fn diff(old: &str, new: &str) -> Option<String> {
    let (o, n) = (parse(old)?, parse(new)?);
    o.members.as_ref()?;
    n.members.as_ref()?;
    match patch(&o, &n) {
        Ok(Some(p)) => Some(p),
        Ok(None) => Some(String::from("{}")),
        Err(()) => None,
    }
}

/// `doc` with `patch` applied, appended to `out`. `None`: an item index that is not one.
fn apply_into(doc: Option<&Value>, patch: &Value, out: &mut String) -> Option<()> {
    match (doc, &patch.members) {
        (Some(Value { members: Some(dm), .. }), Some(pm)) => {
            out.push('{');
            let mut names: Vec<&str> = dm.iter().map(|(k, _)| *k).collect();
            names.extend(pm.iter().map(|(k, _)| *k).filter(|k| !dm.iter().any(|(j, _)| j == k)));
            for (n, k) in names.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(k);
                out.push(':');
                let d = dm.iter().find(|(j, _)| j == k).map(|(_, v)| v);
                match pm.iter().find(|(j, _)| j == k).map(|(_, v)| v) {
                    Some(p) => apply_into(d, p, out)?,
                    None => canon_into(d?, out),
                }
            }
            out.push('}');
        }
        (Some(Value { items: Some(di), .. }), Some(pm)) => {
            for (k, _) in pm {
                let i: usize = k.trim_matches('"').parse().ok()?;
                if i >= di.len() || alloc::format!("\"{i}\"") != *k {
                    return None;
                }
            }
            out.push('[');
            for (n, d) in di.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                let key = alloc::format!("\"{n}\"");
                match pm.iter().find(|(k, _)| *k == key) {
                    Some((_, p)) => apply_into(Some(d), p, out)?,
                    None => canon_into(d, out),
                }
            }
            out.push(']');
        }
        _ => canon_into(patch, out),
    }
    Some(())
}

/// `doc` with `patch` applied, as the page applies it. `None` if either is not a JSON object,
/// or the patch names an item an array does not have.
pub fn apply(doc: &str, patch: &str) -> Option<String> {
    let (d, p) = (parse(doc)?, parse(patch)?);
    d.members.as_ref()?;
    p.members.as_ref()?;
    let mut out = String::new();
    apply_into(Some(&d), &p, &mut out)?;
    Some(out)
}

fn canon_into(v: &Value, out: &mut String) {
    if let Some(m) = &v.members {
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
    } else if let Some(items) = &v.items {
        out.push('[');
        for (n, v) in items.iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            canon_into(v, out);
        }
        out.push(']');
    } else {
        // Strings, numbers and literals as written.
        out.push_str(v.text);
    }
}

/// `s` with every object's members sorted by name and no space between tokens: two documents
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
    fn arrays_item_by_item() {
        let old = r#"{"t":[{"name":"svc","ms":100,"max":5},{"name":"dp","ms":7,"max":9}]}"#;
        let new = r#"{"t":[{"name":"svc","ms":101,"max":5},{"name":"dp","ms":7,"max":9}]}"#;
        assert_eq!(roundtrip(old, new), r#"{"t":{"0":{"ms":101}}}"#);
        // Nested arrays, the cores' samples.
        assert_eq!(roundtrip(r#"{"c":[[[1,2,3]],[[4,5,6]]]}"#, r#"{"c":[[[1,2,3]],[[4,5,7]]]}"#), r#"{"c":{"1":[[4,5,7]]}}"#);
        // A short array: whole is shorter.
        assert_eq!(roundtrip(r#"{"a":[1,2]}"#, r#"{"a":[1,3]}"#), r#"{"a":[1,3]}"#);
        // Another length: whole.
        assert_eq!(roundtrip(r#"{"a":[1,2,3]}"#, r#"{"a":[1,2]}"#), r#"{"a":[1,2]}"#);
        // An item that became an array, or null.
        let long = r#"{"a":[{"x":1111111111},{"y":2222222222},{"z":3333333333}]}"#;
        assert_eq!(roundtrip(long, r#"{"a":[{"x":1111111111},null,{"z":3333333333}]}"#), r#"{"a":{"1":null}}"#);
        // Applying names an item the array lacks.
        assert_eq!(apply(r#"{"a":[1]}"#, r#"{"a":{"1":2}}"#), None);
        assert_eq!(apply(r#"{"a":[1]}"#, r#"{"a":{"00":2}}"#), None);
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
        // Inside an array: names changed, the array whole.
        assert_eq!(roundtrip(r#"{"a":[{"x":1}]}"#, r#"{"a":[{"y":1}]}"#), r#"{"a":[{"y":1}]}"#);
        // An array becoming an object would read as an item patch.
        assert_eq!(diff(r#"{"a":[1]}"#, r#"{"a":{"0":2}}"#), None);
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
