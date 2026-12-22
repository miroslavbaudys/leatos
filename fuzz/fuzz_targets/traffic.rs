//! The saved traffic history (`crates/traffic` `saved`): any bytes, as a
//! record from the data partition. Checks: no panic; what reads is a book
//! that can be used (time, reports) and saved; and what it saves reads
//! back as the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use traffic::{Book, Range};

fuzz_target!(|i: (i64, i16, Vec<u8>)| {
    let (unix, tz, bytes) = i;
    let Some(mut b) = Book::restore(&bytes) else { return };
    if let Some(s) = b.save() {
        assert!(s.len() <= bytes.len() + 64 * 1024);
        assert_eq!(Book::restore(&s).expect("a saved history reads back").save(), Some(s));
    }
    b.tick(Some(unix), 30);
    b.tick(Some(unix.saturating_add(3600)), 30);
    let _ = b.report(Range::Month, tz.into());
    let (rows, hours) = b.size();
    assert!(rows <= traffic::MAX_ROWS);
    assert_eq!(b.save().is_none(), hours == 0);
});
