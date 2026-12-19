//! The fan's control (`crates/emc2301`) with any tachometer registers and
//! temperatures, round after round. Checks: no panic; a speed within what
//! the counter can hold; never below the curve's drive for the temperature
//! (or the fixed one);
//! full speed without a temperature, at the curve's end, and while the fan
//! counts as stopped; `Stopped` and `Turning` alternate.
#![no_main]

use emc2301::{CURVE, Control, Event, FULL, STOPPED_ROUNDS, from_percent, percent, rpm};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut c = Control::new(CURVE);
    let (mut gap, mut last) = (0u32, None);
    let mut fixed = None;
    for r in data.chunks_exact(6) {
        // Mostly unchanged; else by temperature, or a fixed percentage.
        match r[5] {
            p @ 20..=100 => fixed = Some(from_percent(p.into())),
            101..=120 => fixed = None,
            _ => {}
        }
        c.set_fixed(fixed);
        // 0xff: no reading, else about -40 to 130 °C, or any value at all.
        let t = i32::from(i16::from_le_bytes([r[1], r[2]]));
        let mc = match r[0] {
            0xff => None,
            0xfe => Some(t << 16),
            _ => Some(45_000 + t * 5 / 2),
        };
        let speed = rpm(r[3], r[4]);
        assert!(speed.is_none_or(|s| (480..=3_932_160).contains(&s)));
        gap = if speed.is_some() { 0 } else { gap + 1 };
        let event = c.step(mc, speed);
        if let Some(e) = event {
            assert_ne!(last, Some(e));
            assert_eq!(e == Event::Turning, speed.is_some());
            last = Some(e);
        }
        let least = match (mc, fixed) {
            (None, _) => FULL,
            (Some(mc), Some(_)) if mc >= CURVE.high_mc => FULL,
            (Some(_), Some(f)) => f,
            (Some(mc), None) => CURVE.drive(mc),
        };
        assert!(c.drive() >= least);
        assert!(percent(c.drive()) <= 100);
        if gap >= u32::from(STOPPED_ROUNDS) {
            assert_eq!(c.drive(), FULL);
        }
    }
});
