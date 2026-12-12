//! Security headers for the management interface (docs/security-audit.md
//! §5 item 13).
//!
//! The page is one HTML file with one inline `<script>` and one inline
//! `<style>`. [`page_csp`] allows exactly that script, by its SHA-256
//! (CSP Level 2 hash source): a script that an escaping mistake lets a
//! client's DHCP host name, an mDNS name or a log line inject does not run,
//! and neither does an inline event handler or a `javascript:` URL. Styles
//! stay `'unsafe-inline'` (the page sets `style` attributes in the HTML it
//! builds); without a URL the browser may load (`img-src 'self'`, nothing
//! else), injected CSS has nowhere to send what it reads.
//!
//! `form-action 'none'`: every form of the page is handled by its script
//! (`preventDefault`), so a form injected into the page cannot post to
//! `/api/config` from the router's own origin (which the origin check
//! would let through, with cached Basic credentials). `frame-ancestors
//! 'none'` and `X-Frame-Options: DENY` (older browsers): no other site
//! frames the page (clickjacking).
//!
//! Every other response (JSON, text, downloads) gets [`OTHER_CSP`]: an API
//! answer opened directly in the browser runs nothing and loads nothing.

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// For every response but the page.
pub const OTHER_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Sent with every response, next to its `Content-Security-Policy`.
pub const HEADERS: [(&str, &str); 3] = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
];

/// The contents of each inline `<script>` element (no `src`), as the
/// browser hashes them: the bytes between the start tag and `</script>`.
pub fn inline_scripts(html: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start + "<script".len()..];
        let Some(tag_end) = after.find('>') else { break };
        let attrs = &after[..tag_end];
        let body = &after[tag_end + 1..];
        // `<scripts>` or another tag name that starts the same is not one.
        if !(attrs.is_empty() || attrs.starts_with(|c: char| c.is_ascii_whitespace())) {
            rest = body;
            continue;
        }
        let Some(end) = body.find("</script>") else { break };
        if !attrs.contains("src=") {
            out.push(&body[..end]);
        }
        rest = &body[end + "</script>".len()..];
    }
    out
}

/// `'sha256-<base64>'` for a script's text.
pub fn hash_source(script: &str) -> String {
    let digest = Sha256::digest(script.as_bytes());
    let mut s = String::from("'sha256-");
    base64_encode(&digest, &mut s);
    s.push('\'');
    s
}

/// The page's `Content-Security-Policy`: its inline scripts by hash.
pub fn page_csp(html: &str) -> String {
    let mut scripts = String::new();
    for s in inline_scripts(html) {
        scripts.push(' ');
        scripts.push_str(&hash_source(s));
    }
    if scripts.is_empty() {
        scripts.push_str(" 'none'");
    }
    alloc::format!(
        "default-src 'none'; script-src{scripts}; style-src 'unsafe-inline'; img-src 'self'; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

/// Standard base64 with padding (RFC 4648 §4).
fn base64_encode(data: &[u8], out: &mut String) {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut s = String::new();
            base64_encode(input.as_bytes(), &mut s);
            assert_eq!(s, want, "{input:?}");
        }
    }

    #[test]
    fn hash_source_of_a_known_script() {
        // `printf 'alert(1)' | openssl dgst -sha256 -binary | openssl base64`
        assert_eq!(hash_source("alert(1)"), "'sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI='");
    }

    #[test]
    fn inline_scripts_are_found_exactly() {
        let html = "<p><script>a()</script><script src=\"x.js\"></script>\
                    <scripts>no</scripts><script type=\"module\">\nb()\n</script>";
        assert_eq!(inline_scripts(html), ["a()", "\nb()\n"]);
        assert!(inline_scripts("<script>unterminated").is_empty());
    }

    #[test]
    fn a_page_without_scripts_allows_none() {
        assert!(page_csp("<p>hi</p>").contains("script-src 'none';"));
    }

    /// The router's own page: one inline script, allowed by its hash, and
    /// nothing the policy would block without anyone noticing in a test.
    #[test]
    fn the_management_page_fits_its_policy() {
        let page = include_str!("../../../kernel/src/net/mgmt.html");
        let scripts = inline_scripts(page);
        assert_eq!(scripts.len(), 1, "the page has one inline script");
        let csp = page_csp(page);
        assert!(csp.contains(&hash_source(scripts[0])));
        // Blocked by script-src: inline handlers and javascript: URLs in the
        // markup (in the script's own templates too: innerHTML).
        let lower = page.to_ascii_lowercase();
        assert!(!lower.contains("javascript:"), "javascript: URL");
        for handler in ["onclick=", "onchange=", "oninput=", "onsubmit=", "onload=", "onerror=", "onkeydown="] {
            assert!(!lower.contains(handler), "inline handler {handler}");
        }
        // Blocked by default-src / img-src: nothing loaded from elsewhere.
        assert!(!page.contains("<link"), "no external style sheets or icons");
        assert!(!page.contains("<img"), "no images");
        assert!(!page.contains("eval("), "no eval");
        assert!(!page.contains("new Function"), "no new Function");
    }
}
