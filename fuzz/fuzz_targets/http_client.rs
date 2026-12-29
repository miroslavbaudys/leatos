//! The HTTP client (`crates/proto-http` `client`): any response from a
//! list server the internet controls, cut into pieces anywhere, then a
//! clean or cut close; any URL and redirect `Location`. Checks: pieces give
//! the same head, body, end and error as the whole response; the body never
//! passes the limit; a URL that parses prints as one that parses to itself,
//! with a path from `/`; a redirect target is HTTPS by construction.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use proto_http::client::{Answer, Event, Head, Response, Url, request};

#[derive(Arbitrary, Debug)]
struct Input {
    response: Vec<u8>,
    cuts: Vec<u16>,
    clean: bool,
    max_body: u16,
    url: String,
    location: String,
}

type Outcome = (Vec<Head>, Vec<u8>, bool, Option<proto_http::client::Error>);

fn read(parts: &[&[u8]], clean: bool, max: u64) -> Outcome {
    let mut r = Response::new(max);
    let (mut heads, mut body, mut done) = (Vec::new(), Vec::new(), false);
    let mut on = |e: Event<'_>| match e {
        Event::Head(h) => heads.push(h),
        Event::Body(b) => body.extend_from_slice(b),
        Event::Done => {
            assert!(!done, "Done twice");
            done = true;
        }
    };
    let mut err = None;
    for p in parts {
        if let Err(e) = r.feed(p, &mut on) {
            err = Some(e);
            break;
        }
    }
    if err.is_none() {
        err = r.close(clean, &mut on).err();
    }
    assert!(body.len() as u64 <= max);
    assert!(heads.len() <= 1);
    (heads, body, done, err)
}

fuzz_target!(|i: Input| {
    let data = &i.response[..i.response.len().min(64 * 1024)];
    let max = u64::from(i.max_body);
    let whole = read(&[data], i.clean, max);
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut at = 0;
    for &c in i.cuts.iter().take(64) {
        let end = (at + usize::from(c)).min(data.len());
        parts.push(&data[at..end]);
        at = end;
    }
    parts.push(&data[at..]);
    assert_eq!(read(&parts, i.clean, max), whole);
    for h in &whole.0 {
        for have_copy in [false, true] {
            let a = h.answer(have_copy);
            assert_eq!(a == Answer::Content, h.status == 200 && h.header("content-encoding").is_none_or(|v| v.is_empty() || v.eq_ignore_ascii_case("identity")));
            assert_eq!(a == Answer::NotModified, h.status == 304 && have_copy);
            assert!(!matches!(a, Answer::Redirect(_)) || h.is_redirect());
        }
    }

    if let Ok(u) = Url::parse(&i.url) {
        assert!(u.path.starts_with('/') && !u.host.is_empty() && u.port != 0);
        assert_eq!(Url::parse(&u.to_string()), Ok(u.clone()), "{u}");
        let req = request(&u, Some(&i.location), Some(&i.location));
        assert!(req.ends_with(b"\r\n\r\n"));
        // Exactly the lines we wrote: no header smuggled in by a validator.
        let lines = req.windows(2).filter(|w| w == b"\r\n").count();
        assert!((7..=9).contains(&lines), "{lines}");
        if let Ok(next) = u.join(&i.location) {
            assert!(next.to_string().starts_with("https://"));
            assert_eq!(Url::parse(&next.to_string()), Ok(next.clone()));
        }
    }
});
