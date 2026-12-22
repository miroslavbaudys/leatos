//! Query strings of the management API: [`query_param`], and what a poll of
//! `/api/status` asks for ([`StatusOpts`]).

use alloc::string::String;
use alloc::vec::Vec;

/// The value of `key` in a query string (`%XX` and `+` decoded), the first
/// one's. What is not UTF-8 once decoded becomes U+FFFD, so that it counts as
/// a wrong value, never as none; a `%` without two hex digits after it stands
/// for itself.
pub fn query_param(q: &str, key: &str) -> Option<String> {
    let v = q.split('&').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))?;
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (b[i], b.get(i + 1).and_then(|&c| hex(c)), b.get(i + 2).and_then(|&c| hex(c))) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b'+', ..) => {
                out.push(b' ');
                i += 1;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// What a poll of `/api/status` asks for (its query; docs/web-ui.md §5 A).
/// Without one: everything, the histories whole (scripts, the lab).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatusOpts {
    /// `since=N`: the CPU, temperature and memory histories only after
    /// `cpuload` tick N (the last answer's `cpu.seq`).
    pub since: Option<u64>,
    /// `rate_since=N`: the WAN's rate history only after its N-th sample
    /// (the last answer's `rate_seq`).
    pub rate_since: Option<usize>,
    /// `leases=0`: `dhcp_leases` null (`networks[].leases` still counts the
    /// bound ones).
    pub no_leases: bool,
}

impl StatusOpts {
    /// A number that is none counts as not given: the whole history.
    pub fn parse(query: &str) -> Self {
        let mut o = Self::default();
        for (k, v) in query.split('&').filter_map(|kv| kv.split_once('=')) {
            match k {
                "since" => o.since = v.parse().ok(),
                "rate_since" => o.rate_since = v.parse().ok(),
                "leases" => o.no_leases = v == "0",
                _ => {}
            }
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn get(q: &str, key: &str) -> Option<String> {
        query_param(q, key)
    }

    #[test]
    fn parameters_by_their_whole_name_the_first_one() {
        let q = "name=a.example&network=lan&name=b&empty=&flag&rename=x";
        assert_eq!(get(q, "name").as_deref(), Some("a.example"));
        assert_eq!(get(q, "network").as_deref(), Some("lan"));
        assert_eq!(get(q, "empty").as_deref(), Some(""));
        for none in ["flag", "nam", "ame", "net", "missing"] {
            assert_eq!(get(q, none), None, "{none}");
        }
        assert_eq!(get("", "name"), None);
        // Only the first `=` splits.
        assert_eq!(get("then=a=b", "then").as_deref(), Some("a=b"));
    }

    #[test]
    fn percent_and_plus_decoded() {
        for (raw, want) in [
            ("a%2Eexample", "a.example"),
            ("a%2eexample", "a.example"),
            ("a+b%2Bc", "a b+c"),
            // An encoded & or = is part of the value.
            ("a%26network%3Dx", "a&network=x"),
            ("%C5%BElu%C5%A5", "žluť"),
            // Decoded once only.
            ("%2541", "%41"),
            // Not an escape: as it is.
            ("100%", "100%"),
            ("%4", "%4"),
            ("%zz1", "%zz1"),
            ("%%41", "%A"),
            ("%+1", "% 1"),
        ] {
            assert_eq!(get(&("v=".to_string() + raw), "v").as_deref(), Some(want), "{raw}");
        }
        // Not UTF-8, also cut in the middle of a character.
        assert_eq!(get("v=%ff", "v").as_deref(), Some("\u{fffd}"));
        assert_eq!(get("v=a%C5", "v").as_deref(), Some("a\u{fffd}"));
        // The key is not decoded.
        assert_eq!(get("%76=1", "v"), None);
    }

    #[test]
    fn status_polls() {
        let all = StatusOpts::default();
        assert_eq!(StatusOpts::parse(""), all);
        // As the page sends it (web/src/lib/statusmerge.ts).
        assert_eq!(
            StatusOpts::parse("since=90&rate_since=95&leases=0"),
            StatusOpts { since: Some(90), rate_since: Some(95), no_leases: true }
        );
        // Anything unusable: everything.
        for q in ["since=x&rate_since=-1", "since=&rate_since=1.5", "since=99999999999999999999", "leases=1", "leases=", "leases=00", "leases", "Since=1", "x=1&&"] {
            assert_eq!(StatusOpts::parse(q), all, "{q}");
        }
        assert_eq!(StatusOpts::parse("since=0").since, Some(0));
    }
}
