//! Ubiquiti's public list of firmware (docs/unifi-devices.md §34): which
//! release of a model is the newest. No login; asked by model code only.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use serde_json::Value;

pub const SERVER: &str = "https://fw-update.ubnt.com";
/// An answer at most; one about one model has about 1 KiB.
pub const MAX_LIST: u64 = 64 * 1024;
const MAX_MODEL: usize = 16;

/// A release of one model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// As devices report theirs: `8.8.16.20189`.
    pub version: String,
    /// The day it was put on the list: `2026-12-07`; empty: not said.
    pub date: String,
}

/// Where the newest release of `model` is listed. `None`: no model code, so
/// nothing a device calls itself gets into the address.
pub fn url(server: &str, model: &str) -> Option<String> {
    let code = (1..=MAX_MODEL).contains(&model.len()) && model.bytes().all(|b| b.is_ascii_alphanumeric());
    code.then(|| format!("{server}/api/firmware-latest?filter=eq~~platform~~{model}&filter=eq~~channel~~release"))
}

/// The newest release of `model` in the answer. `Ok(None)`: it has none.
pub fn newest(json: &[u8], model: &str) -> Result<Option<Release>, &'static str> {
    if json.len() as u64 > MAX_LIST {
        return Err("too long");
    }
    let v: Value = serde_json::from_slice(json).map_err(|_| "not JSON")?;
    let list = v["_embedded"]["firmware"].as_array().ok_or("no list of firmware")?;
    let all = list.iter().filter(|f| f["platform"] == model && f["channel"] == "release").filter_map(|f| {
        let n = numbers(f["version"].as_str()?)?;
        let date = f["created"].as_str().and_then(|d| d.get(..10)).filter(|d| is_date(d)).unwrap_or("");
        Some((n, date))
    });
    let newest = all.max_by(|a, b| a.0.cmp(&b.0));
    Ok(newest.map(|(n, date)| {
        let n: Vec<String> = n.iter().map(|n| format!("{n}")).collect();
        Release { version: n.join("."), date: date.into() }
    }))
}

/// `has`, as a device reports it, against `other`. By the parts both have:
/// one without its build number is not older for that. `None`: not to be
/// compared.
pub fn compare(has: &str, other: &str) -> Option<Ordering> {
    let (a, b) = (numbers(has)?, numbers(other)?);
    let n = a.len().min(b.len());
    Some(a[..n].cmp(&b[..n]))
}

/// `v8.8.16+20189` and `8.8.16.20189` alike.
fn numbers(v: &str) -> Option<Vec<u32>> {
    let v = v.strip_prefix('v').unwrap_or(v);
    // Four parts, so the length is bounded too.
    let n: Vec<u32> = v.split(['.', '+']).take(5).map(number).collect::<Option<_>>()?;
    (3..=4).contains(&n.len()).then_some(n)
}

/// Digits only (`parse` also takes a `+`).
fn number(s: &str) -> Option<u32> {
    s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse().ok())?
}

fn is_date(d: &str) -> bool {
    d.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As the server answers, shortened.
    const LIST: &str = r#"{"_embedded":{"firmware":[{"channel":"release","created":"2026-12-07T13:36:30Z","file_size":37594108,"platform":"UAP6MP","product":"unifi-firmware","version":"v8.8.16+20189","version_major":8,"_links":{"data":{"href":"https://fw-download.ubnt.com/data/x.bin"}}}]},"_links":{"self":{"href":"https://fw-update.ui.com/api/firmware-latest"}}}"#;

    #[test]
    fn the_newest_release() {
        let r = newest(LIST.as_bytes(), "UAP6MP").unwrap().unwrap();
        assert_eq!((r.version.as_str(), r.date.as_str()), ("8.8.16.20189", "2026-12-07"));
        assert_eq!(newest(LIST.as_bytes(), "USC8"), Ok(None), "another model's");
        assert_eq!(newest(LIST.replace("\"release\"", "\"beta\"").as_bytes(), "UAP6MP"), Ok(None), "not a release");
        assert_eq!(newest(br#"{"_embedded":{"firmware":[]}}"#, "UAP6MP"), Ok(None), "a model it does not know");
        assert_eq!(newest(LIST.replace("v8.8.16+20189", "v8.8.x").as_bytes(), "UAP6MP"), Ok(None), "no version");
        assert_eq!(newest(LIST.replace("2026-12-07T", "<b>").as_bytes(), "UAP6MP").unwrap().unwrap().date, "");
        for bad in ["", "<html>", "[]", "{}", r#"{"_embedded":{"firmware":{}}}"#] {
            assert!(newest(bad.as_bytes(), "UAP6MP").is_err(), "{bad}");
        }
        // Several: the highest number, not the last or the longest text.
        let f = |v: &str| format!(r#"{{"channel":"release","platform":"M","version":"{v}"}}"#);
        let list = format!(r#"{{"_embedded":{{"firmware":[{},{},{}]}}}}"#, f("v8.9.1+30000"), f("v8.10.0+1"), f("v8.9.12+9"));
        assert_eq!(newest(list.as_bytes(), "M").unwrap().unwrap().version, "8.10.0.1");
    }

    #[test]
    fn versions_compared() {
        for (has, other, want) in [
            ("8.8.16.20189", "8.8.16.20189", Some(Ordering::Equal)),
            ("8.8.16.20189", "v8.8.16+20189", Some(Ordering::Equal)),
            ("8.8.16.20189", "8.10.1.100", Some(Ordering::Less)),
            ("8.8.16.20189", "8.8.16.20190", Some(Ordering::Less)),
            ("8.9.1.20300", "8.8.16.20189", Some(Ordering::Greater)),
            ("7.6.11", "7.6.11.17272", Some(Ordering::Equal)),
            ("", "7.6.11.17272", None),
            ("7.6", "7.6.11.17272", None),
            ("7.6.11.1.1", "7.6.11.17272", None),
            ("7.6.11.17272-dev", "7.6.11.17272", None),
            ("7.6.11.99999999999", "7.6.11.17272", None),
            ("7..11.1", "7.6.11.1", None),
        ] {
            assert_eq!(compare(has, other), want, "{has} {other}");
        }
    }

    #[test]
    fn only_a_model_code_gets_into_the_address() {
        let u = url(SERVER, "UAP6MP").unwrap();
        assert_eq!(u, "https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~platform~~UAP6MP&filter=eq~~channel~~release");
        for bad in ["", "A&b=c", "A B", "../x", "A\r\nX: y", "ABCDEFGHIJKLMNOPQ", "Ž1"] {
            assert_eq!(url(SERVER, bad), None, "{bad}");
        }
    }
}
