//! DNS for the LAN: forwarder with cache, local zone (`home.arpa`, RFC 8375) fed by DHCP
//! leases, rebind protection.
//!
//! - [`wire`]: message parsing/building (bounds-checked, fuzz-tested)
//! - [`block`]: blocklists and the config's allow / deny, as keyed hashes
//! - [`zone`]: local authoritative names + reverse records
//! - [`special`]: special-use names answered locally (RFC 6761, 6303, 7686)
//! - [`cache`]: bounded TTL cache with in-place TTL aging
//! - [`resolver`]: zone → special-use → block → cache → upstream, with retries
//!   and merging
//! - [`tcp`]: DNS over TCP framing for one client connection (bounded)
//! - [`upstream`]: which upstream server to ask (health, speed)
//!
//! Design rules (see `docs/architecture.md`): `#![no_std]` + `alloc`,
//! sans-IO (bytes and `now_ms` in, [`resolver::Action`]s out).
//! See `docs/soho-features.md#dns`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod block;
pub mod block_saved;
pub mod cache;
pub mod resolver;
mod siphash;
pub mod special;
pub mod tcp;
pub mod upstream;
pub mod wire;
pub mod zone;
