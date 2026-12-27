//! UniFi switches and access points, the controller's side
//! (docs/unifi-devices.md): the devices keep their firmware and POST an
//! encrypted report to `http://<router>:8080/inform` every few seconds; the
//! answer tells them what to do.
//!
//! - [`packet`]: the packet around both, AES-128-CBC or -GCM, zlib.
//! - [`report`]: what a device says about itself, its ports and who is on them.
//! - [`reply`]: the answers, and `mgmt_cfg` (key, inform address).
//! - [`cfg`]: `system_cfg`, the device's whole configuration as text.
//! - [`discovery`]: the announcements on UDP 10001.
//! - [`firmware`]: Ubiquiti's list of releases.
//!
//! Everything received is untrusted: a factory device uses a key everybody
//! knows ([`Key::FACTORY`]), so anyone on the LAN can send a valid report.
//! Sizes are bounded before memory is used ([`packet::MAX_PACKET`],
//! [`packet::MAX_JSON`], [`report::MAX_PORTS`], ...); values of an
//! unexpected type count as missing.
//!
//! Sans-IO: bytes in, bytes out; the caller brings the time and the random
//! numbers. `#![no_std]` + `alloc`, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cfg;
pub mod discovery;
pub mod firmware;
mod lax;
pub mod packet;
pub mod reply;
pub mod report;
pub mod snappy;

#[cfg(test)]
mod tests;

pub use packet::{Error, Key, Packet};
pub use reply::{MgmtCfg, Reply};
pub use report::Report;

/// An Ethernet address.
pub type Mac = [u8; 6];

/// Where devices send their reports.
pub const INFORM_PORT: u16 = 8080;
/// The path of the POST.
pub const INFORM_PATH: &str = "/inform";
/// Content type of a reply.
pub const CONTENT_TYPE: &str = "application/x-binary";

/// `aa:bb:cc:dd:ee:ff`, either case; nothing else.
pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut mac = [0; 6];
    let mut parts = s.split(':');
    for b in &mut mac {
        let p = parts.next()?;
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}
