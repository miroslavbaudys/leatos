//! The management web server's HTTP/1.1 parser (`crates/proto-http`),
//! reachable from the LAN before authentication. The same bytes are fed
//! whole and in fuzzer-chosen pieces. Checks: the body never exceeds the
//! limit or Content-Length; when both feeds complete, they agree on the
//! head and the body. Also `basic_auth`, `bearer_token`, `image_crc32`,
//! `api::route` (with a password, only the page, `/api/info` and logout pass
//! without credentials), `query_param`, `StatusOpts`, `json_str`, `accepts_gzip` and
//! `check_browser_origin` on what was parsed (the Host/Origin parsers run
//! before auth): a GET with a foreign `Origin` is never refused as cross-site.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto_http::{
    api::{self, Route},
    Foreign, Head, Method, Parser, StatusOpts, accepts_gzip, basic_auth, bearer_token, check_browser_origin, image_crc32, json_str,
    query_param,
};

const MAX_HEAD: usize = 4096;
const MAX_BODY: usize = 8192;

/// Feed `pieces`; Ok((head, body)) once done, Err on an error, None if not
/// finished.
fn feed<'a>(pieces: impl Iterator<Item = &'a [u8]>) -> Option<Result<(Head, Vec<u8>), proto_http::Error>> {
    let mut p = Parser::new(MAX_HEAD, MAX_BODY);
    let mut head = None;
    let mut body = Vec::new();
    for chunk in pieces {
        match p.push(chunk) {
            Err(e) => return Some(Err(e)),
            Ok(step) => {
                if let Some(h) = step.head {
                    assert!(head.is_none(), "head delivered twice");
                    assert!(h.content_length <= MAX_BODY);
                    head = Some(h);
                }
                body.extend_from_slice(step.body);
                assert!(body.len() <= MAX_BODY);
                if let Some(h) = &head {
                    assert!(body.len() <= h.content_length, "more body than Content-Length");
                }
                if step.done {
                    assert!(p.is_done());
                    let h = head.expect("done without a head");
                    assert_eq!(body.len(), h.content_length);
                    // Bytes after the end are ignored.
                    let after = p.push(b"GET / HTTP/1.1\r\n\r\n");
                    assert!(after.is_ok_and(|s| s.body.is_empty() && s.head.is_none()));
                    return Some(Ok((h, body)));
                }
            }
        }
    }
    None
}

fuzz_target!(|input: (Vec<u8>, Vec<u8>)| {
    let (cuts, data) = input;
    let whole = feed(core::iter::once(&data[..]));
    // Pieces at the fuzzer's cut lengths.
    let mut pieces = Vec::new();
    let mut rest = &data[..];
    for &c in &cuts {
        if rest.is_empty() {
            break;
        }
        let n = (c as usize % 64 + 1).min(rest.len());
        pieces.push(&rest[..n]);
        rest = &rest[n..];
    }
    pieces.push(rest);
    let split = feed(pieces.into_iter());
    if let (Some(Ok(a)), Some(Ok(b))) = (&whole, &split) {
        assert_eq!(a, b, "whole and split feeds disagree");
    }
    for r in [whole, split].into_iter().flatten().flatten() {
        let _ = basic_auth(&r.0);
        assert!(bearer_token(&r.0).is_none() || basic_auth(&r.0).is_none());
        let _ = image_crc32(&r.0);
        let _ = StatusOpts::parse(&r.0.query);
        if let Ok(route) = api::route(&r.0) {
            let open = matches!(route, Route::Index | Route::Info | Route::Logout);
            assert_eq!(route.admit(&r.0, true, || Err((401, ""))).is_ok(), open, "{}", r.0.path);
            let _ = route.ready(&r.0, &api::State::default());
        }
        // Decoding only shortens; a value encoded whole comes back.
        for key in ["name", "then", "a"] {
            assert!(query_param(&r.0.query, key).is_none_or(|v| v.len() <= r.0.query.len()));
        }
        let all: String = r.0.path.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(query_param(&format!("x=1&name={all}&name=2"), "name").as_deref(), Some(r.0.path.as_str()));
        let _ = json_str(&r.0.path);
        let _ = r.0.header("authorization");
        // Any text as a weight, not only what follows a header's name.
        for v in [&r.0.path, &r.0.query] {
            let _ = accepts_gzip(&format!("gzip;{v}"));
        }
        // Accept-Encoding (the page served gzipped): never panics; an explicit gzip;q=0
        // refuses whatever follows it.
        if let Some(ae) = r.0.header("accept-encoding") {
            let _ = accepts_gzip(ae);
            assert!(!accepts_gzip(&format!("gzip;q=0,{ae}")));
        }
        let v = check_browser_origin(&r.0, &["lan", "guest.lan"]);
        if r.0.method == Method::Get {
            assert_ne!(v, Err(Foreign::CrossSite), "GET checked for its origin");
        }
    }
});
