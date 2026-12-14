//! The PCF85063A's registers (`crates/pcf85063`) as any chip, or any bus
//! fault, might return them. Checks: no panic; a decoded time is valid,
//! and written back (24-hour mode) it decodes to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pcf85063::{READ_LEN, decode, start, time};

fuzz_target!(|data: &[u8]| {
    let Ok(regs) = <[u8; READ_LEN]>::try_from(data.get(..READ_LEN).unwrap_or(&[])) else { return };
    let Ok(t) = decode(&regs) else { return };
    assert!(t.is_valid(), "decoded an invalid time: {t:?}");
    let w = time(&t).expect("a decoded time encodes");
    let mut back = [0u8; READ_LEN];
    back[0] = start(regs[0]).as_bytes()[1];
    back[4..].copy_from_slice(&w.as_bytes()[1..]);
    assert_eq!(decode(&back), Ok(t));
});
