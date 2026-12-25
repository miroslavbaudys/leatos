//! SHA-512 crypt (`$6$salt$hash`), as in `/etc/shadow`: what other
//! devices' logins are given as (UniFi switches). The router's own
//! passwords use PBKDF2 ([`crate::hash_password`]).
//! Ulrich Drepper, "Unix crypt using SHA-256 and SHA-512".

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha512};

const B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ROUNDS: usize = 5000;
/// Its cost grows with the length; crypt itself has no limit.
pub const MAX_PASSWORD: usize = 128;

/// With a fresh salt from `pool`.
pub fn sha512_crypt(password: &str, pool: &mut crate::Pool) -> String {
    let mut salt = [0u8; 16];
    pool.fill(&mut salt);
    let salt = salt.map(|b| B64[usize::from(b & 63)]);
    with_salt(password.as_bytes(), &salt)
}

fn with_salt(pw: &[u8], salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(16)];
    let b: [u8; 64] = Sha512::new().chain_update(pw).chain_update(salt).chain_update(pw).finalize().into();
    let repeat = |d: &[u8; 64], len: usize| -> Vec<u8> { d.iter().copied().cycle().take(len).collect() };

    let mut h = Sha512::new().chain_update(pw).chain_update(salt).chain_update(repeat(&b, pw.len()));
    let mut n = pw.len();
    while n > 0 {
        if n & 1 != 0 {
            h.update(b);
        } else {
            h.update(pw);
        }
        n >>= 1;
    }
    let mut a: [u8; 64] = h.finalize().into();

    let mut h = Sha512::new();
    for _ in 0..pw.len() {
        h.update(pw);
    }
    let p = repeat(&h.finalize().into(), pw.len());
    let mut h = Sha512::new();
    for _ in 0..16 + usize::from(a[0]) {
        h.update(salt);
    }
    let s = repeat(&h.finalize().into(), salt.len());

    for i in 0..ROUNDS {
        let mut h = Sha512::new();
        if i % 2 != 0 { h.update(&p) } else { h.update(a) }
        if i % 3 != 0 {
            h.update(&s);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i % 2 != 0 { h.update(a) } else { h.update(&p) }
        a = h.finalize().into();
    }

    let mut out = format!("$6${}$", String::from_utf8_lossy(salt));
    let mut put = |mut v: u32, chars| {
        for _ in 0..chars {
            out.push(char::from(B64[(v & 63) as usize]));
            v >>= 6;
        }
    };
    // Bytes i, i + 21, i + 42, turned by one place from group to group.
    for i in 0..21 {
        let g = [a[i], a[i + 21], a[i + 42]].map(u32::from);
        let (x, y, z) = (g[i % 3], g[(i + 1) % 3], g[(i + 2) % 3]);
        put(x << 16 | y << 8 | z, 4);
    }
    put(u32::from(a[63]), 2);
    out
}

/// Is `password` the one of `hash` ([`sha512_crypt`])?
pub fn verify(password: &str, hash: &str) -> bool {
    is_sha512_crypt(hash)
        && hash.split('$').nth(2).is_some_and(|salt| crate::ct_eq(with_salt(password.as_bytes(), salt.as_bytes()).as_bytes(), hash.as_bytes()))
}

/// A hash that no password is known for, always the same for `seed` (which
/// it does not reveal): a login nobody can use, for a device that must
/// have one.
pub fn locked(seed: &[u8]) -> String {
    let d = |n: u8| -> [u8; 64] { Sha512::new().chain_update(b"leatos no login").chain_update([n]).chain_update(seed).finalize().into() };
    let text: String = [d(0), d(1)].as_flattened().iter().take(16 + 86).map(|b| char::from(B64[usize::from(b & 63)])).collect();
    let (salt, hash) = text.split_at(16);
    format!("$6${salt}${hash}")
}

/// Looks like what [`sha512_crypt`] makes.
pub fn is_sha512_crypt(s: &str) -> bool {
    let mut parts = s.split('$');
    let ok = |p: Option<&str>, len: core::ops::RangeInclusive<usize>| {
        p.is_some_and(|p| len.contains(&p.len()) && p.bytes().all(|c| B64.contains(&c)))
    };
    parts.next() == Some("")
        && parts.next() == Some("6")
        && ok(parts.next(), 1..=16)
        && ok(parts.next(), 86..=86)
        && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hashes() {
        // The first from the specification, the others from `openssl passwd -6`.
        for (pw, want) in include_str!("crypt_vectors.txt").lines().filter_map(|l| l.split_once('\t')) {
            let salt = want.split('$').nth(2).unwrap();
            assert_eq!(with_salt(pw.as_bytes(), salt.as_bytes()), want, "{pw}");
            assert!(is_sha512_crypt(want));
            assert!(verify(pw, want) && !verify(&(String::from(pw) + "x"), want));
        }
    }

    #[test]
    fn a_new_salt_every_time() {
        let mut pool = crate::Pool::new(b"seed");
        let (a, b) = (sha512_crypt("x", &mut pool), sha512_crypt("x", &mut pool));
        assert!(a != b && is_sha512_crypt(&a) && is_sha512_crypt(&b), "{a} {b}");
        assert!(is_sha512_crypt(&locked(b"k")) && locked(b"k") == locked(b"k") && locked(b"k") != locked(b"l"));
        for bad in ["", "$6$", "$5$salt$x", "x", &a[..a.len() - 1], &a.replace("$6$", "$6$a:b"), &(a.clone() + "$")] {
            assert!(!is_sha512_crypt(bad) && !verify("x", bad), "{bad}");
        }
    }
}
