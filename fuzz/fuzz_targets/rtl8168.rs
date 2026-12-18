//! What a Realtek NIC (or a bus fault) might put into its registers and RX
//! descriptors (`crates/rtl8168`). Checks: no panic; a frame is handed out
//! only from a descriptor the chip returned, and fits the buffer with its
//! FCS; the station address is unicast.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtl8168::{DESC_OWN, MAX_RX_BUF, Rx, link, mac, missed_since, model, rx_frame, rx_give};

fuzz_target!(|input: (u32, u32, u16)| {
    let (a, b, n) = input;
    let buf_len = (usize::from(n) % MAX_RX_BUF + 1).next_multiple_of(8).min(MAX_RX_BUF);
    match rx_frame(a, buf_len) {
        None => assert!(a & DESC_OWN != 0),
        Some(Rx::Frame(len)) => {
            assert!(a & DESC_OWN == 0 && len > 0 && len + 4 <= buf_len);
        }
        Some(Rx::Drop) => assert!(a & DESC_OWN == 0),
    }
    assert_eq!(rx_frame(rx_give(buf_len, b & 1 != 0), buf_len), None);
    if let Some(m) = mac(a, b) {
        assert!(m[0] & 1 == 0 && m != [0; 6]);
    }
    let _ = model(a);
    let (_, speed, _) = link(a as u8);
    assert!(matches!(speed, 10 | 100 | 1000));
    let (d, last) = missed_since(a, n);
    assert_eq!(n.wrapping_add(d), last);
});
