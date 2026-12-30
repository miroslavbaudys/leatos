//! A full backup file (`crates/backup`, docs/backup.md): what `POST
//! /api/restore` and `leatstore restore` take. Any text never panics; a
//! backup that parses is within the store's bounds, writes itself back to
//! the same backup, and its leases round-trip through the store's record.
//! Half of the inputs are put into the `[config]` of a valid file.
#![no_main]

use backup::Backup;
use libfuzzer_sys::fuzz_target;
use proto_dhcp::v4::persist;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let Ok(text) = core::str::from_utf8(rest) else { return };
    let text = match mode & 1 {
        0 => text.into(),
        _ => format!("[backup]\nformat = 1\n{text}\n[config]\nversion = 2\n"),
    };
    let Ok(b) = Backup::parse(&text) else { return };
    assert!(b.lease_count() <= persist::MAX_LEASES && b.leases.len() <= persist::MAX_NETWORKS);
    assert!(b.fitting() <= b.lease_count());
    let again = Backup::parse(&b.to_toml()).expect("a backup reads back");
    assert_eq!(again, b);
    let (version, rec) = persist::encode_record(&b.leases, b.wan_prefix, None);
    assert_eq!(persist::decode_version(version, &rec), Ok((b.leases, b.wan_prefix)));
});
