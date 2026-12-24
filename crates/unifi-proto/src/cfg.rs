//! A device's configuration as text: `key=value` lines. A device replaces
//! everything it has with the text it is sent, so a change starts from the
//! complete text ([`Cfg::parse`]) and keeps the lines nobody here knows.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Longest text read ([`Cfg::parse`]).
pub const MAX_CFG: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CfgError {
    TooLarge,
    /// A line without `=`, or with a character that is not allowed.
    Line(usize),
    /// A value that would break its line, or a key with other characters
    /// than letters, digits, `.`, `_` and `-`.
    Value,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cfg(Vec<(String, String)>);

fn key_ok(k: &str) -> bool {
    !k.is_empty() && k.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn value_ok(v: &str) -> bool {
    !v.chars().any(char::is_control)
}

impl Cfg {
    pub fn new() -> Cfg {
        Cfg::default()
    }

    /// Reads the text; comments and empty lines are dropped, of a key given
    /// twice the last value counts.
    pub fn parse(text: &str) -> Result<Cfg, CfgError> {
        if text.len() > MAX_CFG {
            return Err(CfgError::TooLarge);
        }
        // Sorted, to find repeated keys without comparing all with all.
        let mut lines = Vec::new();
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(CfgError::Line(n + 1))?;
            if !key_ok(k) || !value_ok(v) {
                return Err(CfgError::Line(n + 1));
            }
            lines.push((k, n, v));
        }
        lines.sort_unstable();
        lines.reverse();
        lines.dedup_by_key(|l| l.0);
        lines.sort_unstable_by_key(|l| l.1);
        Ok(Cfg(lines.into_iter().map(|(k, _, v)| (k.to_string(), v.to_string())).collect()))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|l| l.0 == key).map(|l| l.1.as_str())
    }

    /// Sets a value in place, or adds it at the end.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), CfgError> {
        if !key_ok(key) || !value_ok(value) {
            return Err(CfgError::Value);
        }
        match self.0.iter_mut().find(|l| l.0 == key) {
            Some(l) => l.1 = value.to_string(),
            None => self.0.push((key.to_string(), value.to_string())),
        }
        Ok(())
    }

    /// Removes `prefix` and everything below it: `switch.vlan` takes
    /// `switch.vlan.1.id`, not `switch.vlanx`.
    pub fn remove(&mut self, prefix: &str) {
        self.0.retain(|(k, _)| !k.strip_prefix(prefix).is_some_and(|r| r.is_empty() || r.starts_with('.')));
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(self.0.iter().map(|(k, v)| k.len() + v.len() + 2).sum());
        for (k, v) in &self.0 {
            out.extend([k, "=", v, "\n"]);
        }
        out
    }
}
