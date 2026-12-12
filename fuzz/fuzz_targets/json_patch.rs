//! The event stream's patches (`proto_http::json_patch`, docs/web-ui.md §6 step 7): the input
//! split at its first 0xff byte into two documents. Never panics; when `diff` gives a patch,
//! `apply` of it to the first document means the same as the second (`canonical`), and a
//! document's patch against itself is `{}`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto_http::json_patch::{apply, canonical, diff};

fuzz_target!(|data: &[u8]| {
    let (a, b) = match data.iter().position(|&c| c == 0xff) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, data),
    };
    let (Ok(a), Ok(b)) = (core::str::from_utf8(a), core::str::from_utf8(b)) else {
        return;
    };
    let _ = canonical(a);
    if let Some(p) = diff(a, b) {
        let got = apply(a, &p).expect("a patch applies to its base");
        assert_eq!(canonical(&got), canonical(b), "patch {p}");
        assert_eq!(diff(a, a).as_deref(), Some("{}"));
    }
});
