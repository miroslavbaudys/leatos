//! HTTP/1.1, client side, for downloads (blocklists, docs/dns-blocklists.md
//! §5), sans-IO:
//!
//! - [`Url`]: an `https://` URL (no other scheme, no user info), and where a
//!   redirect's `Location` leads ([`Url::join`]).
//! - [`request`]: a GET's bytes: `Connection: close`, `Accept-Encoding:
//!   identity`, optional `If-None-Match` / `If-Modified-Since`.
//! - [`Response`]: incremental response parser. The head is buffered up
//!   to [`MAX_HEAD`]; the **body streams through** in the caller's chunks:
//!   by `Content-Length`, chunked (RFC 9112 §7.1), or until the connection
//!   closes, which only counts when the close was clean (TLS close_notify).
//!   Up to [`MAX_INTERIM`] 1xx heads are skipped; 204 and 304 have no body.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bytes of a response head at most (status line and headers).
pub const MAX_HEAD: usize = 16 * 1024;
/// A URL's length at most.
pub const MAX_URL: usize = 2048;
/// A chunk-size or trailer line at most.
const MAX_LINE: usize = 1024;
/// 1xx heads before the real one at most.
const MAX_INTERIM: u8 = 8;
/// Trailer lines at most.
const MAX_TRAILERS: usize = 64;

/// An `https://` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    /// Lower-case host name, or an address (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    /// From the first `/`, with the query; never empty; no fragment.
    pub path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlError {
    TooLong,
    /// Spaces, control or non-ASCII characters.
    BadChar,
    /// Not `https://` (plain `http://` included: lists must come over TLS).
    NotHttps,
    UserInfo,
    BadHost,
    BadPort,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UrlError::TooLong => "the URL is too long",
            UrlError::BadChar => "spaces, control or non-ASCII characters (percent-encode them)",
            UrlError::NotHttps => "must start with https://",
            UrlError::UserInfo => "no user name or password in the URL",
            UrlError::BadHost => "the host must be a DNS name or an IP address",
            UrlError::BadPort => "the port must be 1–65535",
        })
    }
}

fn is_host_name(h: &str) -> bool {
    let h = h.strip_suffix('.').unwrap_or(h);
    (1..=253).contains(&h.len())
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl Url {
    pub fn parse(s: &str) -> Result<Url, UrlError> {
        if s.len() > MAX_URL {
            return Err(UrlError::TooLong);
        }
        if s.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(UrlError::BadChar);
        }
        let rest = match s.get(..8) {
            Some(p) if p.eq_ignore_ascii_case("https://") => &s[8..],
            _ => return Err(UrlError::NotHttps),
        };
        let rest = rest.split('#').next().unwrap_or("");
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(UrlError::UserInfo);
        }
        let port_of = |p: &str| {
            Some(p)
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p != 0)
                .ok_or(UrlError::BadPort)
        };
        let (host, port) = if let Some(r) = authority.strip_prefix('[') {
            let (h, after) = r.split_once(']').ok_or(UrlError::BadHost)?;
            h.parse::<Ipv6Addr>().map_err(|_| UrlError::BadHost)?;
            let port = match after {
                "" => 443,
                p => port_of(p.strip_prefix(':').ok_or(UrlError::BadHost)?)?,
            };
            (h.to_ascii_lowercase(), port)
        } else {
            let (h, port) = match authority.split_once(':') {
                Some((h, p)) => (h, port_of(p)?),
                None => (authority, 443),
            };
            let h = h.to_ascii_lowercase();
            if h.parse::<Ipv4Addr>().is_err() && !is_host_name(&h) {
                return Err(UrlError::BadHost);
            }
            (h.strip_suffix('.').map(String::from).unwrap_or(h), port)
        };
        let path = match path.strip_prefix('?') {
            Some(q) => format!("/?{q}"),
            None if path.is_empty() => String::from("/"),
            None => String::from(path),
        };
        Ok(Url { host, port, path })
    }

    /// Where a redirect's `Location` leads from this URL: an absolute
    /// URL (HTTPS only), `//host/path`, `/path`, a path relative to this
    /// one's directory, or only a new query (RFC 3986 §5.2, without the
    /// fragment, which is not sent).
    pub fn join(&self, location: &str) -> Result<Url, UrlError> {
        let loc = location.trim();
        // Absolute only with a scheme in front: a query may hold a URL too.
        let scheme = loc.split_once("://").map(|(s, _)| s);
        if scheme.is_some_and(|s| s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))) {
            return Url::parse(loc).map(Url::without_dots);
        }
        if loc.starts_with("//") {
            return Url::parse(&format!("https:{loc}")).map(Url::without_dots);
        }
        let base = self.path.split('?').next().unwrap_or("/");
        let path = if loc.starts_with('/') {
            String::from(loc)
        } else if loc.is_empty() || loc.starts_with('#') {
            self.path.clone()
        } else if loc.starts_with('?') {
            format!("{base}{loc}")
        } else {
            let dir = &base[..base.rfind('/').map_or(0, |i| i + 1)];
            format!("{dir}{loc}")
        };
        Url::parse(&format!("https://{}{path}", self.authority())).map(Url::without_dots)
    }

    /// The path without `.` and `..` (RFC 3986 §5.2.4); the query stays.
    fn without_dots(mut self) -> Url {
        let (path, query) = self.path.split_at(self.path.find('?').unwrap_or(self.path.len()));
        let mut out: Vec<&str> = Vec::new();
        let mut segments = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
        while let Some(s) = segments.next() {
            if s == ".." {
                out.pop();
            }
            if s != "." && s != ".." {
                out.push(s);
            } else if segments.peek().is_none() {
                out.push(""); // a directory: ends in `/`
            }
        }
        self.path = format!("/{}{query}", out.join("/"));
        self
    }

    /// The host as a URL writes it: an IPv6 address in brackets.
    fn host_part(&self) -> String {
        if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() }
    }

    /// `host` or `host:port` (the `Host` header).
    pub fn authority(&self) -> String {
        if self.port == 443 { self.host_part() } else { format!("{}:{}", self.host_part(), self.port) }
    }

    /// The host when it is an address literal.
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}{}", self.authority(), self.path)
    }
}

/// A value fit to send back in a header (no CR, LF or other controls).
fn header_safe(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b == b'\t' || (b' '..0x7f).contains(&b))
}

/// A GET for `url`: the validators of an earlier answer (`etag`,
/// `last_modified`, as the server sent them) make it conditional (304).
pub fn request(url: &Url, etag: Option<&str>, last_modified: Option<&str>) -> Vec<u8> {
    let mut r = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: leatos\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        url.path,
        url.authority()
    );
    if let Some(e) = etag.filter(|v| header_safe(v)) {
        r.push_str(&format!("If-None-Match: {e}\r\n"));
    }
    if let Some(m) = last_modified.filter(|v| header_safe(v)) {
        r.push_str(&format!("If-Modified-Since: {m}\r\n"));
    }
    r.push_str("\r\n");
    r.into_bytes()
}

/// A response head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    /// (lower-case name, trimmed value), in order.
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The first header called `name` (lower case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// 301, 302, 303, 307, 308.
    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
    }

    /// What the answer means for a download; `have_copy`: an earlier one is
    /// there, which a 304 can declare current.
    pub fn answer(&self, have_copy: bool) -> Answer {
        // We ask for `identity` only; some servers send a stored .gz anyway.
        let encoded = self
            .headers
            .iter()
            .filter(|(n, _)| n == "content-encoding")
            .flat_map(|(_, v)| v.split(','))
            .map(str::trim)
            .find(|v| !v.is_empty() && !v.eq_ignore_ascii_case("identity"));
        match self.status {
            200 if let Some(e) = encoded => Answer::Failed(format!("the answer is compressed ({e})")),
            200 => Answer::Content,
            304 if have_copy => Answer::NotModified,
            304 => Answer::Failed("HTTP 304 (not modified), but there is no earlier copy".into()),
            code if self.is_redirect() => match self.header("location") {
                Some(l) => Answer::Redirect(l.into()),
                None => Answer::Failed(format!("HTTP {code} without a Location")),
            },
            code => Answer::Failed(format!("HTTP {code}")),
        }
    }
}

/// [`Head::answer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// 200: the body is the file (as it is: not compressed).
    Content,
    /// 304: the copy its validators were sent for is current.
    NotModified,
    /// To this `Location` ([`Url::join`]).
    Redirect(String),
    /// Anything else, also other 2xx (no whole file); why.
    Failed(String),
}

/// What the parser found.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Head(Head),
    /// The next part of the body (decoded from chunks).
    Body(&'a [u8]),
    /// The response is complete.
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    HeadTooLarge,
    BadStatusLine,
    BadHeader,
    /// `Content-Length` not a number, or several that disagree.
    BadLength,
    /// A `Transfer-Encoding` other than `chunked`.
    BadTransferEncoding,
    BadChunk,
    /// The body is longer than the caller allows.
    TooLarge,
    /// The connection ended before the response did (or without a clean
    /// close for a body that runs until the close).
    Truncated,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::HeadTooLarge => "response head too large",
            Error::BadStatusLine => "bad status line",
            Error::BadHeader => "bad header line",
            Error::BadLength => "bad Content-Length",
            Error::BadTransferEncoding => "unsupported Transfer-Encoding",
            Error::BadChunk => "bad chunk",
            Error::TooLarge => "body too large",
            Error::Truncated => "connection closed before the response ended",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    Head,
    Length(u64),
    UntilClose,
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers(usize),
    Done,
    Failed(Error),
}

/// One response being read.
pub struct Response {
    st: St,
    /// The head, or a chunk-size / trailer line, so far.
    buf: Vec<u8>,
    /// 1xx heads so far.
    interim: u8,
    max_body: u64,
    body: u64,
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A whole head, up to and with its empty line. Bytes that are not UTF-8
/// (allowed in values: `obs-text`, RFC 9110 §5.5) are replaced; in a name
/// they are an error.
fn parse_head(raw: &[u8]) -> Result<Head, Error> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let status_line = lines.next().ok_or(Error::BadStatusLine)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") || version.len() != 8 || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::BadStatusLine);
    }
    let status: u16 = code.parse().map_err(|_| Error::BadStatusLine)?;
    if !(100..=599).contains(&status) {
        return Err(Error::BadStatusLine);
    }
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            break;
        }
        let (name, value) = l.split_once(':').ok_or(Error::BadHeader)?;
        if !is_token(name) {
            return Err(Error::BadHeader); // obs-fold and spaces before the colon too
        }
        headers.push((name.to_ascii_lowercase(), value.trim_matches([' ', '\t']).to_string()));
    }
    Ok(Head { status, headers })
}

/// How the body of `head` is framed (RFC 9112 §6.3).
fn framing(head: &Head, max_body: u64) -> Result<St, Error> {
    if head.status < 200 || head.status == 204 || head.status == 304 {
        return Ok(St::Done);
    }
    let te: Vec<&str> = head.headers.iter().filter(|(n, _)| n == "transfer-encoding").map(|(_, v)| v.as_str()).collect();
    if !te.is_empty() {
        return if te.len() == 1 && te[0].eq_ignore_ascii_case("chunked") {
            Ok(St::ChunkSize)
        } else {
            Err(Error::BadTransferEncoding)
        };
    }
    let mut len = None;
    for (_, v) in head.headers.iter().filter(|(n, _)| n == "content-length") {
        for part in v.split(',') {
            let p = part.trim();
            if p.is_empty() || p.len() > 19 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::BadLength);
            }
            let n: u64 = p.parse().map_err(|_| Error::BadLength)?;
            if len.is_some_and(|l| l != n) {
                return Err(Error::BadLength);
            }
            len = Some(n);
        }
    }
    match len {
        Some(n) if n > max_body => Err(Error::TooLarge),
        Some(0) => Ok(St::Done),
        Some(n) => Ok(St::Length(n)),
        None => Ok(St::UntilClose),
    }
}

impl Response {
    /// A body longer than `max_body` bytes is an error.
    pub fn new(max_body: u64) -> Self {
        Response { st: St::Head, buf: Vec::new(), interim: 0, max_body, body: 0 }
    }

    pub fn is_done(&self) -> bool {
        self.st == St::Done
    }

    /// Body bytes so far.
    pub fn body_len(&self) -> u64 {
        self.body
    }

    /// The next bytes from the connection; `on` gets the head, body parts
    /// and the end as they are found. Bytes after the end are ignored.
    pub fn feed(&mut self, data: &[u8], mut on: impl FnMut(Event<'_>)) -> Result<(), Error> {
        let r = self.feed_inner(data, &mut on);
        if let Err(e) = r {
            self.st = St::Failed(e);
        }
        r
    }

    /// The connection ended; `clean` = with a TLS close_notify.
    pub fn close(&mut self, clean: bool, mut on: impl FnMut(Event<'_>)) -> Result<(), Error> {
        match self.st {
            St::Done => Ok(()),
            St::Failed(e) => Err(e),
            St::UntilClose if clean => {
                self.st = St::Done;
                on(Event::Done);
                Ok(())
            }
            _ => {
                self.st = St::Failed(Error::Truncated);
                Err(Error::Truncated)
            }
        }
    }

    fn feed_inner(&mut self, mut data: &[u8], on: &mut impl FnMut(Event<'_>)) -> Result<(), Error> {
        if let St::Failed(e) = self.st {
            return Err(e);
        }
        while !data.is_empty() {
            match self.st {
                St::Failed(e) => return Err(e),
                St::Done => return Ok(()),
                St::Head => {
                    // Look for the empty line from where the last search
                    // stopped (an LF split from its CR still matches).
                    let had = self.buf.len();
                    let from = had.saturating_sub(3);
                    let room = MAX_HEAD + 4 - self.buf.len().min(MAX_HEAD + 4);
                    let take = data.len().min(room.max(1));
                    self.buf.extend_from_slice(&data[..take]);
                    let lf = self.buf[from..].windows(2).position(|w| w == b"\n\n").map(|i| from + i + 2);
                    let crlf = self.buf[from..].windows(3).position(|w| w == b"\n\r\n").map(|i| from + i + 3);
                    let end = match (lf, crlf) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    let Some(end) = end else {
                        if self.buf.len() > MAX_HEAD {
                            return Err(Error::HeadTooLarge);
                        }
                        data = &data[take..];
                        continue;
                    };
                    let head = parse_head(&self.buf[..end])?;
                    // It ends in `data` (an end before it was found then).
                    data = &data[end - had..];
                    self.buf.clear();
                    if (100..200).contains(&head.status) {
                        // 1xx: the real head follows (101 Switching Protocols is never asked for).
                        self.interim += 1;
                        if head.status == 101 || self.interim > MAX_INTERIM {
                            return Err(Error::BadStatusLine);
                        }
                        continue;
                    }
                    let st = framing(&head, self.max_body)?;
                    on(Event::Head(head));
                    self.st = st;
                    if st == St::Done {
                        on(Event::Done);
                        return Ok(());
                    }
                }
                St::Length(rem) => {
                    let n = data.len().min(usize::try_from(rem).unwrap_or(usize::MAX));
                    self.emit(&data[..n], on)?;
                    data = &data[n..];
                    let rem = rem - n as u64;
                    self.st = if rem == 0 { St::Done } else { St::Length(rem) };
                    if rem == 0 {
                        on(Event::Done);
                    }
                }
                St::UntilClose => {
                    self.emit(data, on)?;
                    data = &[];
                }
                St::ChunkSize | St::ChunkEnd | St::Trailers(_) => {
                    let Some(l) = self.take_line(&mut data)? else { continue };
                    match self.st {
                        St::ChunkSize => {
                            let hex = l.split(|&b| b == b';').next().unwrap_or(&[]);
                            let hex = core::str::from_utf8(hex).map_err(|_| Error::BadChunk)?.trim_matches([' ', '\t']);
                            if hex.is_empty() || hex.len() > 15 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err(Error::BadChunk);
                            }
                            let size = u64::from_str_radix(hex, 16).map_err(|_| Error::BadChunk)?;
                            if self.body.saturating_add(size) > self.max_body {
                                return Err(Error::TooLarge);
                            }
                            self.st = if size == 0 { St::Trailers(0) } else { St::ChunkData(size) };
                        }
                        St::ChunkEnd => {
                            if !l.is_empty() {
                                return Err(Error::BadChunk);
                            }
                            self.st = St::ChunkSize;
                        }
                        St::Trailers(n) => {
                            if l.is_empty() {
                                self.st = St::Done;
                                on(Event::Done);
                            } else if n + 1 > MAX_TRAILERS {
                                return Err(Error::BadChunk);
                            } else {
                                self.st = St::Trailers(n + 1);
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                St::ChunkData(rem) => {
                    let n = data.len().min(usize::try_from(rem).unwrap_or(usize::MAX));
                    self.emit(&data[..n], on)?;
                    data = &data[n..];
                    let rem = rem - n as u64;
                    self.st = if rem == 0 { St::ChunkEnd } else { St::ChunkData(rem) };
                }
            }
        }
        Ok(())
    }

    /// A whole line from `buf` + `data` (consumed), or None if its end has
    /// not come yet.
    fn take_line(&mut self, data: &mut &[u8]) -> Result<Option<Vec<u8>>, Error> {
        match data.iter().position(|&c| c == b'\n') {
            Some(i) => {
                self.buf.extend_from_slice(&data[..i]);
                *data = &data[i + 1..];
                let mut l = core::mem::take(&mut self.buf);
                if l.last() == Some(&b'\r') {
                    l.pop();
                }
                if l.len() > MAX_LINE {
                    return Err(Error::BadChunk);
                }
                Ok(Some(l))
            }
            None => {
                self.buf.extend_from_slice(data);
                *data = &[];
                if self.buf.len() > MAX_LINE {
                    return Err(Error::BadChunk);
                }
                Ok(None)
            }
        }
    }

    fn emit(&mut self, part: &[u8], on: &mut impl FnMut(Event<'_>)) -> Result<(), Error> {
        self.body += part.len() as u64;
        if self.body > self.max_body {
            return Err(Error::TooLarge);
        }
        if !part.is_empty() {
            on(Event::Body(part));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything `r` makes of `data` fed in pieces of `size`, then a
    /// close: (head, body, done, error).
    fn read(data: &[u8], size: usize, clean: bool, max: u64) -> (Option<Head>, Vec<u8>, bool, Option<Error>) {
        let mut r = Response::new(max);
        let (mut head, mut body, mut done) = (None, Vec::new(), false);
        let mut on = |e: Event<'_>| match e {
            Event::Head(h) => head = Some(h),
            Event::Body(b) => body.extend_from_slice(b),
            Event::Done => done = true,
        };
        let mut err = None;
        for c in data.chunks(size.max(1)) {
            if let Err(e) = r.feed(c, &mut on) {
                err = Some(e);
                break;
            }
        }
        if err.is_none() {
            err = r.close(clean, &mut on).err();
        }
        (head, body, done, err)
    }

    /// The same at every piece size.
    fn read_all(data: &[u8], clean: bool, max: u64) -> (Option<Head>, Vec<u8>, bool, Option<Error>) {
        let whole = read(data, data.len(), clean, max);
        for size in 1..data.len() {
            assert_eq!(read(data, size, clean, max), whole, "pieces of {size}");
        }
        whole
    }

    #[test]
    fn answers_of_a_download() {
        let of = |status: u16, headers: &[(&str, &str)]| {
            let h = Head { status, headers: headers.iter().map(|&(n, v)| (n.into(), v.into())).collect() };
            // Only a 304 depends on an earlier copy.
            assert_eq!(h.answer(false) == h.answer(true), status != 304);
            h.answer(true)
        };
        let to = [("location", "/next")];
        // A Location only counts in a redirect.
        assert_eq!(of(200, &to), Answer::Content);
        assert_eq!(of(304, &to), Answer::NotModified);
        assert!(matches!(Head { status: 304, headers: Vec::new() }.answer(false), Answer::Failed(_)));
        for code in [301, 302, 303, 307, 308] {
            assert_eq!(of(code, &to), Answer::Redirect("/next".into()), "{code}");
            assert_eq!(of(code, &[]), Answer::Failed(format!("HTTP {code} without a Location")));
        }
        // 206: a part would pass for the whole list.
        for code in [201, 204, 206, 300, 305, 404, 429, 500, 503] {
            assert_eq!(of(code, &to), Answer::Failed(format!("HTTP {code}")));
        }
    }

    #[test]
    fn content_length() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nETag: \"abc\"\r\nX: a:b \r\n\r\nhello worldEXTRA";
        let (h, body, done, err) = read_all(r, false, 100);
        let h = h.unwrap();
        assert_eq!((h.status, h.header("etag"), h.header("x")), (200, Some("\"abc\""), Some("a:b")));
        assert_eq!((&body[..], done, err), (&b"hello world"[..], true, None));
        // Over the limit: refused from the header.
        assert_eq!(read(r, 100, false, 10).3, Some(Error::TooLarge));
        // Cut short.
        assert_eq!(read(&r[..50], 100, true, 100).3, Some(Error::Truncated));
    }

    #[test]
    fn chunked_with_extensions_and_trailers() {
        let r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let (h, body, done, err) = read_all(r, false, 100);
        assert_eq!(h.unwrap().status, 200);
        assert_eq!((&body[..], done, err), (&b"hello world"[..], true, None));
        assert_eq!(read(r, 7, false, 8).3, Some(Error::TooLarge));
        let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
        assert_eq!(read(bad, 100, false, 100).3, Some(Error::BadChunk));
        let no_crlf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabX\r\n";
        assert_eq!(read(no_crlf, 100, false, 100).3, Some(Error::BadChunk));
        let gzip = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        assert_eq!(read(gzip, 100, false, 100).3, Some(Error::BadTransferEncoding));
    }

    #[test]
    fn until_close_counts_only_a_clean_close() {
        let r = b"HTTP/1.0 200 OK\n\nall of it";
        let (_, body, done, err) = read_all(r, true, 100);
        assert_eq!((&body[..], done, err), (&b"all of it"[..], true, None));
        let (_, _, done, err) = read(r, 100, false, 100);
        assert_eq!((done, err), (false, Some(Error::Truncated)));
    }

    #[test]
    fn no_body_and_interim_heads() {
        for r in [&b"HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n"[..], b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n"] {
            let (h, body, done, err) = read_all(r, false, 100);
            assert!(h.is_some() && body.is_empty() && done && err.is_none());
        }
        let r = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let (h, body, done, _) = read_all(r, false, 100);
        assert_eq!((h.unwrap().status, &body[..], done), (200, &b"ok"[..], true));
        let r = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n";
        let h = read_all(r, false, 100).0.unwrap();
        assert!(h.is_redirect() && h.header("location") == Some("/next"));
    }

    #[test]
    fn bad_heads() {
        for (r, e) in [
            (&b"HTTP/2 200 OK\r\n\r\n"[..], Error::BadStatusLine),
            (b"HTTP/1.1 20 OK\r\n\r\n", Error::BadStatusLine),
            (b"HTTP/1.1 700 X\r\n\r\n", Error::BadStatusLine),
            (b"HTTP/1.1 101 Switching\r\n\r\n", Error::BadStatusLine),
            (b"HTTP/1.1 200 OK\r\nNo colon\r\n\r\n", Error::BadHeader),
            (b"HTTP/1.1 200 OK\r\nA: 1\r\n folded\r\n\r\n", Error::BadHeader),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n", Error::BadLength),
            (b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", Error::BadLength),
        ] {
            assert_eq!(read(r, 100, false, 100).3, Some(e), "{}", String::from_utf8_lossy(r));
        }
        let mut big = b"HTTP/1.1 200 OK\r\n".to_vec();
        big.extend(core::iter::repeat_n(b'x', MAX_HEAD));
        assert_eq!(read(&big, 1000, false, 100).3, Some(Error::HeadTooLarge));
        // Agreeing duplicates are fine.
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok";
        assert_eq!(read(r, 100, false, 100).1, b"ok");
    }

    #[test]
    fn urls() {
        let u = Url::parse("HTTPS://Big.OISD.nl/domainswild2?x=1#frag").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.path.as_str()), ("big.oisd.nl", 443, "/domainswild2?x=1"));
        assert_eq!(u.to_string(), "https://big.oisd.nl/domainswild2?x=1");
        let u = Url::parse("https://[2001:db8::1]:8443").unwrap();
        assert_eq!((u.authority(), u.path.as_str(), u.ip()), (String::from("[2001:db8::1]:8443"), "/", "2001:db8::1".parse().ok()));
        assert_eq!(Url::parse("https://203.0.113.1?a").unwrap().path, "/?a");
        for (s, e) in [
            ("http://x.example/", UrlError::NotHttps),
            ("ftp://x.example/", UrlError::NotHttps),
            ("https://u:p@x.example/", UrlError::UserInfo),
            ("https://x.example:0/", UrlError::BadPort),
            ("https://x.example:99999/", UrlError::BadPort),
            ("https://x.example:+1/", UrlError::BadPort),
            ("https://x..example/", UrlError::BadHost),
            ("https:///path", UrlError::BadHost),
            ("https://[nope]/", UrlError::BadHost),
            ("https://x.example/a b", UrlError::BadChar),
            ("https://x.example/\u{e9}", UrlError::BadChar),
        ] {
            assert_eq!(Url::parse(s), Err(e), "{s}");
        }
        let base = Url::parse("https://lists.example:8443/dir/list.txt?q").unwrap();
        for (loc, want) in [
            ("https://cdn.example/x", "https://cdn.example/x"),
            ("//cdn.example/y", "https://cdn.example/y"),
            ("/abs", "https://lists.example:8443/abs"),
            ("rel.txt", "https://lists.example:8443/dir/rel.txt"),
        ] {
            assert_eq!(base.join(loc).unwrap().to_string(), want, "{loc}");
        }
        assert_eq!(base.join("http://cdn.example/x"), Err(UrlError::NotHttps));
    }

    #[test]
    fn requests() {
        let u = Url::parse("https://lists.example:8443/l.txt").unwrap();
        let r = String::from_utf8(request(&u, Some("\"v1\""), Some("Sat, 05 Dec 2026 10:00:00 GMT"))).unwrap();
        assert!(r.starts_with("GET /l.txt HTTP/1.1\r\nHost: lists.example:8443\r\n"), "{r}");
        assert!(r.contains("If-None-Match: \"v1\"\r\n") && r.contains("If-Modified-Since: Sat, 05 Dec 2026 10:00:00 GMT\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
        // A validator with a line break is not sent back.
        let r = String::from_utf8(request(&u, Some("x\r\nEvil: 1"), None)).unwrap();
        assert!(!r.contains("Evil") && !r.contains("If-None-Match"));
    }

    #[test]
    fn redirect_with_a_url_in_its_query() {
        let u = Url::parse("https://lists.example/a/b.txt").unwrap();
        for (to, want) in [
            ("/get?src=https://cdn.example/l.txt", "https://lists.example/get?src=https://cdn.example/l.txt"),
            ("c.txt?u=https://x.example/", "https://lists.example/a/c.txt?u=https://x.example/"),
            ("?u=https://x.example/", "https://lists.example/a/b.txt?u=https://x.example/"),
            ("//cdn.example/?u=https://x.example/", "https://cdn.example/?u=https://x.example/"),
            ("HTTPS://cdn.example/l", "https://cdn.example/l"),
        ] {
            assert_eq!(u.join(to).map(|u| u.to_string()), Ok(want.into()), "{to}");
        }
        assert_eq!(u.join("http://cdn.example/l"), Err(UrlError::NotHttps));
        assert_eq!(u.join("ftp://cdn.example/l"), Err(UrlError::NotHttps));
    }

    #[test]
    fn redirects_as_rfc_3986() {
        let u = Url::parse("https://h.example/a/d/b.txt?q=1").unwrap();
        for (to, want) in [
            // §5.3: nothing, a query or a fragment alone keep the path.
            ("", "/a/d/b.txt?q=1"),
            ("#top", "/a/d/b.txt?q=1"),
            ("?x=1", "/a/d/b.txt?x=1"),
            ("?x=1#top", "/a/d/b.txt?x=1"),
            // §5.2.4: dot segments, in the path only.
            ("../c.txt", "/a/c.txt"),
            ("./c.txt", "/a/d/c.txt"),
            ("../../../c.txt", "/c.txt"),
            ("..", "/a/"),
            (".", "/a/d/"),
            ("/x/./y/../c.txt?p=../z", "/x/c.txt?p=../z"),
            ("x/..", "/a/d/"),
            ("//h.example/x/../c.txt", "/c.txt"),
            ("https://h.example/x/../c.txt", "/c.txt"),
            // Not dot segments.
            ("..c/.d/e..", "/a/d/..c/.d/e.."),
            ("/x//y/", "/x//y/"),
        ] {
            assert_eq!(u.join(to).map(|u| u.path), Ok(want.into()), "{to}");
        }
        assert_eq!(Url::parse("https://h.example?q").unwrap().join("?x").unwrap().path, "/?x");
    }

    #[test]
    fn a_compressed_body_is_no_content() {
        let of = |v: &[&str]| Head { status: 200, headers: v.iter().map(|&v| ("content-encoding".into(), v.into())).collect() }.answer(false);
        for v in [&["gzip"][..], &["br"], &["identity, gzip"], &["identity", "zstd"]] {
            assert!(matches!(of(v), Answer::Failed(why) if why.contains(v[v.len() - 1].rsplit(' ').next().unwrap())), "{v:?}");
        }
        for v in [&[][..], &["identity"], &["Identity"], &[""]] {
            assert_eq!(of(v), Answer::Content, "{v:?}");
        }
    }

    #[test]
    fn a_header_in_latin_1_is_no_error() {
        let r = b"HTTP/1.1 200 D\xe9j\xe0\r\nContent-Disposition: attachment; filename=\"bloqu\xe9e.txt\"\r\nContent-Length: 2\r\n\r\nok";
        let (h, body, done, err) = read_all(r, false, 100);
        assert_eq!((h.unwrap().header("content-length"), &body[..], done, err), (Some("2"), &b"ok"[..], true, None));
        // A name must still be ASCII.
        let r = b"HTTP/1.1 200 OK\r\nX\xe9: 1\r\n\r\n";
        assert_eq!(read_all(r, false, 100).3, Some(Error::BadHeader));
    }

    #[test]
    fn a_flood_of_interim_heads_ends() {
        // One TLS record of them once overflowed the kernel's stack.
        let flood = b"HTTP/1.1 100\n\n".repeat(4000);
        assert!(read(&flood, flood.len(), false, 100).3.is_some());
        assert!(read(&flood, 7, false, 100).3.is_some());
        // A few before the real head are fine.
        let mut r = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n".repeat(3);
        r.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        assert_eq!(&read_all(&r, false, 100).1, b"ok");
    }
}
