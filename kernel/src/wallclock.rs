//! Wall-clock time (UTC), once SNTP has set it (`net::ntp`).
//!
//! The kernel's clock is monotonic (`timer`, from power-on). SNTP gives a
//! [`proto_sntp::Clock`]: Unix ns as a function of the uptime, corrected
//! for the counter's rate error and slewed instead of stepped
//! (`proto_sntp::discipline`). Unknown until the first sync.
//!
//! The battery-backed RTC (`crate::rtc`: the apu4's CMOS clock, the CM4 IO
//! board's PCF85063A) is read
//! once at boot ([`init_rtc`]) but is **not** the wall clock: a dead
//! battery or a clock set wrong must not pass for the time, and in the lab
//! it would hide a broken SNTP. It is only a hint ([`rtc_hint`]) for
//! checking DNS-over-TLS certificate dates before SNTP
//! (`proto_dot::verify`), used only where it cannot lock DNS out.
//!
//! [`RtcSync`] (driven by `net::ntp`) keeps the RTC right to about a
//! millisecond, though it counts whole seconds: it measures where the
//! RTC's seconds begin by reading it at planned instants (no busy wait),
//! and when it is more than [`RTC_TOLERANCE_NS`] off the wall clock it
//! writes it at a wall-clock half second (`crate::rtc::write` releases the
//! divider; the next second follows 500 ms later), then measures again.
//! A clock that keeps its sub-second phase through that (the apu4's FCH)
//! is found by that check and from then on kept to the nearest second.
//!
//! Holding the time from the RTC: each measurement that finds the RTC
//! within tolerance of the SNTP-synced clock is a *mark* (Unix seconds,
//! upstream stratum, whether only the nearest second is right), stored with the leases (`net::svc::LeaseStore`,
//! `proto_dhcp::v4::persist` version 3). At the next boot, before any
//! SNTP sync, the wall clock is taken from the RTC if it reads at or after
//! the stored mark and at most [`MAX_HOLD_SECS`] past it (a reset RTC
//! reads earlier, one set far off reads beyond): measured every
//! [`HOLD_MEASURE_EVERY_NS`] and fed to a `proto_sntp::discipline` like SNTP
//! samples, so the counter's rate error is learned against the RTC.
//! [`holding`] tells `net::ntp` to serve it with the dispersion of an RTC
//! (`proto_sntp::server::Source::from_rtc`); the first SNTP sync ends it.

use crate::{println, timer};
pub use proto_dhcp::v4::persist::RtcMark;
use alloc::format;
use alloc::string::String;
use core::fmt;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// The disciplined clock, once SNTP synced.
static CLOCK: spin::Mutex<Option<proto_sntp::Clock>> = spin::Mutex::new(None);
/// The RTC's time as Unix ns at monotonic 0; `i64::MIN` = none.
static RTC_OFFSET: AtomicI64 = AtomicI64::new(i64::MIN);
/// The RTC's last check against SNTP: from the
/// store at boot, and the newest one this boot (to be stored).
static STORED_MARK: spin::Mutex<Option<RtcMark>> = spin::Mutex::new(None);
static MARK: spin::Mutex<Option<RtcMark>> = spin::Mutex::new(None);
/// Holding the time from the RTC: the stored mark it relies on.
static HOLDING: spin::Mutex<Option<RtcMark>> = spin::Mutex::new(None);

const SEC: i64 = 1_000_000_000;

/// Set from SNTP (`proto_sntp::Client::clock`). Its monotonic base must
/// be the one `net::ntp` measures with: `timer::uptime`.
pub fn set(clock: proto_sntp::Clock) {
    *CLOCK.lock() = Some(clock);
}

/// Unix ns minus uptime ns, now (it changes slowly: rate and slew).
fn offset() -> Option<i64> {
    let c = (*CLOCK.lock())?;
    let u = uptime_ns();
    Some(c.unix_at(u.max(0) as u64) - u)
}

fn uptime_ns() -> i64 {
    timer::uptime().as_nanos() as i64
}

/// The time, if known.
pub fn now() -> Option<UnixTime> {
    offset().map(|off| UnixTime(off.saturating_add(uptime_ns())))
}

/// The time as SNTP gave it: `None` also while the RTC's is held, which
/// is good enough to serve but could refuse a valid certificate, and SNTP
/// with it (its servers' names need DNS).
pub fn synced_now() -> Option<UnixTime> {
    if holding().is_some() { None } else { now() }
}

/// The wall clock (SNTP's, or the RTC's while holding).
pub fn clock() -> Option<proto_sntp::Clock> {
    *CLOCK.lock()
}

/// The stored mark, read with the leases at boot.
pub fn restore_mark(mark: Option<RtcMark>) {
    *STORED_MARK.lock() = mark;
}

/// The newest mark (this boot's, else the stored one): what to store.
pub fn mark() -> Option<RtcMark> {
    MARK.lock().or(*STORED_MARK.lock())
}

/// Holding the time from the RTC: the mark it relies on.
pub fn holding() -> Option<RtcMark> {
    *HOLDING.lock()
}

/// One read of the RTC: the interval of RTC offsets (Unix ns at monotonic
/// 0) it allows. It showed second `r` at some instant `u` between the
/// uptimes before and after the read, so `r ≤ offset + u < r + 1 s`.
fn rtc_probe() -> Option<(i64, i64)> {
    static READS: AtomicU64 = AtomicU64::new(0);
    let n = READS.fetch_add(1, Ordering::Relaxed) + 1;
    if crate::config::rtc_lab_fail().is_some_and(|(from, count)| n >= from && n - from < count) {
        return None;
    }
    let ua = uptime_ns();
    let d = crate::rtc::read().filter(DateTime::is_valid)?;
    let ub = uptime_ns();
    let r = d.unix_secs() * SEC;
    Some((r - ub, r + SEC - ua))
}

/// Read the RTC once at boot (after `timer::init_clock`).
pub fn init_rtc() {
    match rtc_probe() {
        Some((lo, hi)) => {
            let mid = lo + (hi - lo) / 2;
            RTC_OFFSET.store(mid, Ordering::Release);
            let d = DateTime::from_unix_secs((mid + uptime_ns()).div_euclid(SEC));
            println!("  rtc             : {d} (a hint until SNTP, not the clock)");
        }
        None => println!("  rtc             : none"),
    }
}

/// What the RTC says now (its last measured offset plus the uptime), if
/// it read as a date. Unverified: see the module comment.
pub fn rtc_hint() -> Option<UnixTime> {
    let off = RTC_OFFSET.load(Ordering::Acquire);
    (off != i64::MIN).then(|| UnixTime(off.saturating_add(uptime_ns())))
}

/// RTC error tolerated before it is rewritten.
pub const RTC_TOLERANCE_NS: i64 = 100_000_000;
/// A measurement ends once the RTC's offset is known this well…
const PROBE_PRECISION_NS: i64 = 1_000_000;
/// … or after this many reads (late wake-ups split less than half).
const MAX_PROBES: u32 = 24;
/// Least time from one read to the next.
const PROBE_GAP_NS: i64 = 20_000_000;
/// Further off than this, the first read is enough to decide on a write.
const COARSE_NS: i64 = 2 * SEC;
/// The divider is released this close to a half second, or the write
/// waits for the next one ([`MAX_WRITE_TRIES`] times, then writes anyway).
const WRITE_SLACK_NS: i64 = 2_000_000;
const MAX_WRITE_TRIES: u32 = 30;
/// How early a write is planned, and how long after it the check starts.
const WRITE_LEAD_NS: i64 = 50_000_000;
const VERIFY_AFTER_NS: i64 = SEC;
/// From the divider's release to the RTC's first update (MC146818, QEMU).
const RELEASE_DELAY_NS: i64 = SEC / 2;
/// A write that leaves the RTC's sub-second phase within this of where it
/// was shows a clock whose divider reset does not restart its seconds
/// (the apu4's FCH, 2026-12-04): only the seconds value can be set.
const PHASE_SAME_NS: i64 = 20_000_000;
/// Error tolerated on such a clock: half a second (the seconds value is
/// the nearest one), plus a margin so a drifting phase near ±500 ms is
/// not rewritten back and forth.
const FIXED_PHASE_TOLERANCE_NS: i64 = SEC / 2 + 50_000_000;
/// Writes in a row that the check still finds out of tolerance before
/// the RTC is left as it is until the next hourly measurement.
const MAX_MISSES: u32 = 3;
/// A read that fails is repeated after this long; this many in a row make
/// the RTC unreadable.
const READ_RETRY_NS: i64 = 250_000_000;
const MAX_BAD_READS: u32 = 4;
/// The RTC is measured again this often while the wall clock is known.
const MEASURE_EVERY_NS: i64 = 3600 * SEC;
/// The RTC is taken as the time at most this long after its last check.
pub const MAX_HOLD_SECS: i64 = 7 * 86_400;
/// While holding, the RTC is measured this often (the rate fit's samples).
const HOLD_MEASURE_EVERY_NS: i64 = 64 * SEC;

enum RtcState {
    /// Nothing to do until `next` (uptime ns), or until SNTP syncs.
    Idle { next: Option<i64> },
    /// Narrowing the RTC's offset to `[lo, hi)`; next read at `next`.
    Measure { lo: i64, hi: i64, probes: u32, next: i64 },
    /// Write at the half second at `at`.
    Write { at: i64, tries: u32 },
}

/// Keeps the RTC aligned with the wall clock (see the module comment).
/// Inert where there is no RTC (aarch64).
pub struct RtcSync {
    state: RtcState,
    /// The RTC's error (RTC − wall clock, ns) from the last measurement,
    /// for the log line of the write that follows.
    err: Option<i64>,
    /// Uptime and error of the check after our last write: the drift rate.
    since: Option<(i64, i64)>,
    /// The measurement in progress checks a write.
    verify: bool,
    /// A measurement was compared with the wall clock.
    compared: bool,
    /// SNTP synced this boot, and its stratum.
    sntp: bool,
    stratum: u8,
    /// Holding the time from the RTC: the rate fit over its measurements.
    hold: Option<proto_sntp::discipline::Discipline>,
    /// Told the log why the RTC is not taken as the time.
    refused: bool,
    /// The wall-clock phase (ns into the second) at which a clock whose
    /// phase cannot be set ticks; `None`: writes align it to the second.
    phase: Option<i64>,
    /// The error measured before our last write (for the phase check).
    before: Option<i64>,
    /// Lab (`rtc_lab_phase=N`): the first write puts the tick N ms into
    /// the second; every later one leaves the divider alone (`lab_fixed`),
    /// so QEMU keeps that phase as the apu4's RTC keeps its own.
    lab_phase: Option<i64>,
    lab_fixed: bool,
    /// Writes in a row whose check found the RTC out of tolerance or
    /// unreadable.
    misses: u32,
    /// Reads in a row that failed.
    bad_reads: u32,
}

impl Default for RtcSync {
    fn default() -> Self {
        Self::new()
    }
}

impl RtcSync {
    pub fn new() -> Self {
        let next = crate::rtc::present().then_some(0);
        RtcSync {
            state: RtcState::Idle { next },
            err: None,
            since: None,
            verify: false,
            compared: false,
            sntp: false,
            stratum: 0,
            hold: None,
            refused: false,
            phase: None,
            before: None,
            lab_phase: crate::config::rtc_lab_phase_ms().map(|ms| ms as i64 * 1_000_000),
            lab_fixed: false,
            misses: 0,
            bad_reads: 0,
        }
    }

    /// SNTP set the wall clock (its source at `stratum`): holding the
    /// RTC's time ends; compare soon if never compared yet.
    pub fn synced(&mut self, stratum: u8) {
        self.sntp = true;
        self.stratum = stratum;
        if self.hold.take().is_some() {
            *HOLDING.lock() = None;
            println!("  rtc             : SNTP synced, no longer holding the RTC's time");
        }
        if !self.compared
            && crate::rtc::present()
            && let RtcState::Idle { next } = &mut self.state
        {
            *next = Some(0);
        }
    }

    /// When [`Self::poll`] must run next (uptime ns), if ever.
    pub fn next_deadline_ns(&self) -> Option<u64> {
        let at = match self.state {
            RtcState::Idle { next } => next?,
            RtcState::Measure { next, .. } => next,
            RtcState::Write { at, .. } => at,
        };
        Some(at.max(0) as u64)
    }

    /// Do what is due.
    pub fn poll(&mut self) {
        let now = uptime_ns();
        match self.state {
            RtcState::Idle { next: Some(t) } if now >= t => {
                self.state = RtcState::Measure { lo: i64::MIN, hi: i64::MAX, probes: 0, next: now };
                self.probe();
            }
            RtcState::Measure { next, .. } if now >= next => self.probe(),
            RtcState::Write { at, tries } if now >= at => self.write(tries),
            _ => {}
        }
    }

    fn probe(&mut self) {
        let RtcState::Measure { lo, hi, probes, .. } = self.state else { return };
        let Some((plo, phi)) = rtc_probe() else {
            let now = uptime_ns();
            self.bad_reads += 1;
            if self.bad_reads < MAX_BAD_READS {
                // Perhaps only this read (the CM4's is on an I2C bus).
                self.state = RtcState::Measure { lo, hi, probes, next: now + READ_RETRY_NS };
                return;
            }
            // Unreadable (dead battery, garbage date): write it if we can,
            // but not for ever.
            self.bad_reads = 0;
            self.err = None;
            if core::mem::take(&mut self.verify) {
                self.misses += 1;
                if self.misses >= MAX_MISSES {
                    println!(
                        "  rtc             : still unreadable after {} writes: left as it is until the next hourly check",
                        self.misses
                    );
                    self.misses = 0;
                    self.state = RtcState::Idle { next: Some(now + MEASURE_EVERY_NS) };
                    return;
                }
            }
            self.state = match offset().filter(|_| self.sntp) {
                Some(off) => RtcState::Write { at: next_release(off, self.tick_at()), tries: 0 },
                None => RtcState::Idle { next: None },
            };
            return;
        };
        self.bad_reads = 0;
        let (mut lo, mut hi) = (lo.max(plo), hi.min(phi));
        if lo >= hi {
            // Inconsistent with the earlier reads (the RTC was set or
            // jumped): start over from this one.
            (lo, hi) = (plo, phi);
        }
        let probes = probes + 1;
        let mid = lo + (hi - lo) / 2;
        let coarse = offset().is_some_and(|off| (mid - off).abs() > COARSE_NS);
        if hi - lo <= PROBE_PRECISION_NS || probes >= MAX_PROBES || coarse {
            self.measured(mid);
            return;
        }
        // Read next where an RTC with offset `mid` changes its second:
        // whichever side it falls on halves the interval.
        let u0 = uptime_ns() + PROBE_GAP_NS;
        let next = u0 + (-(u0 + mid)).rem_euclid(SEC);
        self.state = RtcState::Measure { lo, hi, probes, next };
    }

    fn measured(&mut self, rtc_off: i64) {
        RTC_OFFSET.store(rtc_off, Ordering::Release);
        let now = uptime_ns();
        if !self.sntp {
            self.hold_step(rtc_off, now);
            return;
        }
        let Some(off) = offset() else {
            // Nothing to compare with until SNTP (`synced`).
            self.state = RtcState::Idle { next: None };
            return;
        };
        self.compared = true;
        let err = rtc_off - off;
        if self.verify {
            self.verify = false;
            self.since = Some((now, err));
            println!("  rtc             : set, {} from the wall clock", fmt_ns(err));
            let moved = self.before.map(|b| wrap(err - b));
            if self.phase.is_none()
                && err.abs() > RTC_TOLERANCE_NS
                && moved.is_some_and(|m| m.abs() < PHASE_SAME_NS)
                && crate::config::rtc_fixed_phase()
            {
                // The write changed the seconds, not when they tick.
                println!(
                    "  rtc             : a write does not move its phase (still {} into the second): kept to the nearest second from now on",
                    fmt_ns(wrap(err))
                );
                self.phase = Some((-err).rem_euclid(SEC));
            }
            self.misses = if err.abs() > self.tolerance() { self.misses + 1 } else { 0 };
            if self.misses >= MAX_MISSES {
                // Never rewrite it in a loop (it did every 9 s on the apu4
                // when the delay was taken as 500 ms).
                println!(
                    "  rtc             : still {} off after {} writes: left as it is until the next hourly check",
                    fmt_ns(err),
                    self.misses
                );
                self.misses = 0;
                self.err = Some(err);
                self.state = RtcState::Idle { next: Some(now + MEASURE_EVERY_NS) };
                return;
            }
        }
        self.err = Some(err);
        if self.phase.is_some() {
            // It drifts: follow it.
            self.phase = Some((-err).rem_euclid(SEC));
        }
        self.state = if err.abs() > self.tolerance() {
            RtcState::Write { at: next_release(off, self.tick_at()), tries: 0 }
        } else {
            // Right: a mark for the next boot.
            *MARK.lock() = Some(RtcMark {
                verified: (off + now).div_euclid(SEC),
                stratum: self.stratum,
                coarse: err.abs() > RTC_TOLERANCE_NS,
            });
            RtcState::Idle { next: Some(now + MEASURE_EVERY_NS) }
        };
    }

    /// A measurement before any SNTP sync: hold the RTC's time if the
    /// stored mark vouches for it.
    fn hold_step(&mut self, rtc_off: i64, now: i64) {
        if self.hold.is_none() {
            let rtc_secs = (rtc_off + now).div_euclid(SEC);
            let stored = *STORED_MARK.lock();
            let ok = stored.filter(|m| rtc_secs >= m.verified && rtc_secs - m.verified <= MAX_HOLD_SECS);
            let Some(mark @ RtcMark { verified: v, stratum: st, .. }) = ok else {
                if !self.refused {
                    self.refused = true;
                    println!(
                        "  rtc             : not taken as the time ({})",
                        match stored {
                            None => String::from("never checked against SNTP"),
                            Some(RtcMark { verified: v, .. }) if rtc_secs < v => format!("reads before its last check, {}", DateTime::from_unix_secs(v)),
                            Some(RtcMark { verified: v, .. }) => format!("last checked {} days ago", (rtc_secs - v) / 86_400),
                        }
                    );
                }
                self.state = RtcState::Idle { next: None };
                return;
            };
            self.hold = Some(proto_sntp::discipline::Discipline::new());
            *HOLDING.lock() = Some(mark);
            println!(
                "  rtc             : holding its time until SNTP: {}, checked against SNTP (stratum {st}) {} min before",
                DateTime::from_unix_secs(rtc_secs),
                (rtc_secs - v) / 60
            );
        }
        let Some(d) = self.hold.as_mut() else { return };
        let at = now.max(0) as u64;
        let s = proto_sntp::Sample { offset: rtc_off, delay: 0, stratum: 0, at, leap: 0, root_delay: 0, root_dispersion: 0 };
        d.add(&s, at);
        if let Some(c) = d.clock() {
            *CLOCK.lock() = Some(c);
        }
        self.state = RtcState::Idle { next: Some(now + HOLD_MEASURE_EVERY_NS) };
    }

    /// Where in the wall-clock second the RTC's first update after a
    /// write should fall: 0, or the clock's own phase when it is fixed.
    fn tick_at(&self) -> i64 {
        self.phase.or(self.lab_phase).unwrap_or(0)
    }

    fn tolerance(&self) -> i64 {
        if self.phase.is_some() { FIXED_PHASE_TOLERANCE_NS } else { RTC_TOLERANCE_NS }
    }

    fn write(&mut self, tries: u32) {
        let Some(off) = offset() else {
            self.state = RtcState::Idle { next: None };
            return;
        };
        let wall = off + uptime_ns();
        // The first update after the release must fall on a whole second,
        // or (phase fixed) on the clock's own tick: half a second after
        // the release either way, so the written second is the right one.
        let late = wrap(wall + RELEASE_DELAY_NS - self.tick_at());
        if late.abs() > WRITE_SLACK_NS && tries < MAX_WRITE_TRIES {
            self.state = RtcState::Write { at: next_release(off, self.tick_at()), tries: tries + 1 };
            return;
        }
        // The second it shows until that update: the one nearest to it,
        // less one.
        let secs = (wall + RELEASE_DELAY_NS + SEC / 2).div_euclid(SEC) - 1;
        let d = DateTime::from_unix_secs(secs);
        let divider_reset = !self.lab_fixed;
        crate::rtc::write(&d, divider_reset);
        let released = uptime_ns();
        // Its next second begins half a second after the release.
        RTC_OFFSET.store((secs + 1) * SEC - released - RELEASE_DELAY_NS, Ordering::Release);
        let was = match self.err {
            Some(e) => {
                let drift = self
                    .since
                    .filter(|&(t, _)| released > t)
                    .map(|(t, e0)| {
                        let ppb = i128::from(e - e0) * 1_000_000_000 / i128::from(released - t);
                        format!(" after {} h ({} ppm)", (released - t) / (3600 * SEC), fmt_ppb(ppb as i64))
                    })
                    .unwrap_or_default();
                // Whole seconds off: where in the second it ticks, too.
                let phase = if e.abs() >= SEC { format!(" ({} into the second)", fmt_ns(wrap(e))) } else { String::new() };
                format!("was {} off{phase}{drift}, ", fmt_ns(e))
            }
            None => String::new(),
        };
        let rel = wrap(off + released + RELEASE_DELAY_NS - self.tick_at());
        println!(
            "  rtc             : {was}set to {d} ({} {} from plan)",
            if divider_reset { "divider released" } else { "written" },
            fmt_ns(rel)
        );
        self.before = self.err;
        self.err = None;
        if self.lab_phase.take().is_some() {
            self.lab_fixed = true;
        }
        self.verify = true;
        self.state = RtcState::Idle { next: Some(released + VERIFY_AFTER_NS) };
    }
}

/// `ns` reduced to [-SEC/2, SEC/2): where it lies in its second.
fn wrap(ns: i64) -> i64 {
    (ns + SEC / 2).rem_euclid(SEC) - SEC / 2
}

/// The uptime at which to release the divider so that the RTC's first
/// update, [`RELEASE_DELAY_NS`] later, falls `tick_at` into a wall-clock
/// second; at least [`WRITE_LEAD_NS`] from now.
fn next_release(off: i64, tick_at: i64) -> i64 {
    let w = off + uptime_ns() + WRITE_LEAD_NS + RELEASE_DELAY_NS;
    let first_update = (w - tick_at).div_euclid(SEC) * SEC + SEC + tick_at;
    first_update - RELEASE_DELAY_NS - off
}

/// `-3 s` from a second on, `12.3 ms` below it, `456 µs` below 1 ms.
fn fmt_ns(ns: i64) -> String {
    let (sign, a) = (if ns < 0 { "-" } else { "" }, ns.unsigned_abs());
    if a >= SEC as u64 {
        format!("{sign}{} s", a / SEC as u64)
    } else if a >= 1_000_000 {
        format!("{sign}{}.{} ms", a / 1_000_000, a % 1_000_000 / 100_000)
    } else {
        format!("{sign}{} µs", a / 1000)
    }
}

/// Parts per billion as ppm with one decimal and a sign.
pub fn fmt_ppb(ppb: i64) -> String {
    let (sign, a) = (if ppb < 0 { "-" } else { "+" }, ppb.unsigned_abs());
    format!("{sign}{}.{}", a / 1000, a % 1000 / 100)
}

/// Nanoseconds since 1970-01-01T00:00:00Z.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnixTime(pub i64);

impl UnixTime {
    pub fn secs(self) -> i64 {
        self.0.div_euclid(1_000_000_000)
    }
}

/// ISO 8601 in UTC, to the second: `2026-11-14T12:34:56Z`.
impl fmt::Display for UnixTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        DateTime::from_unix_secs(self.secs()).fmt(f)
    }
}

/// A calendar date and time in UTC (the RTC's registers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

impl DateTime {
    pub fn is_valid(&self) -> bool {
        let dim = match self.month {
            2 if self.year.is_multiple_of(4) && (!self.year.is_multiple_of(100) || self.year.is_multiple_of(400)) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => 0,
        };
        (1..=dim).contains(&self.day) && self.hour < 24 && self.min < 60 && self.sec < 60
    }

    pub fn unix_secs(&self) -> i64 {
        days_from_civil(i64::from(self.year), u32::from(self.month), u32::from(self.day)) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.min) * 60
            + i64::from(self.sec)
    }

    pub fn from_unix_secs(secs: i64) -> Self {
        let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        let (y, m, d) = civil_from_days(days);
        DateTime {
            year: y.clamp(0, i64::from(u16::MAX)) as u16,
            month: m as u8,
            day: d as u8,
            hour: (rem / 3600) as u8,
            min: (rem / 60 % 60) as u8,
            sec: (rem % 60) as u8,
        }
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.min, self.sec
        )
    }
}

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// (year, month, day) → days since 1970-01-01 (Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
