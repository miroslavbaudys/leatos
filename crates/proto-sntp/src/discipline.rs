//! Clock discipline: from the samples, a [`Clock`] that runs at the right
//! rate and moves without steps.
//!
//! - The samples' offsets ([`Sample::offset`]: Unix ns at monotonic 0) are
//!   against the raw monotonic counter, whose rate is slightly wrong (x86:
//!   the TSC, calibrated in 10 ms against the PIT). A least-squares line
//!   through the last [`HISTORY`] offsets gives that error (its slope: the
//!   frequency) and a smoothed offset for now. Open loop: the fit sees only
//!   raw offsets, never the clock's own corrections, so there is no loop
//!   to keep stable.
//! - The clock follows the fit: where a new fit differs from where the
//!   clock is now, the difference is slewed out at up to [`MAX_SLEW_PPB`] (time
//!   never goes back, no step), unless it is beyond
//!   [`STEP_THRESHOLD`](crate::STEP_THRESHOLD): then it steps (the first
//!   sync too). A sample that far from the fit's prediction also starts
//!   the history over (the time source or the path changed).

use crate::{STEP_THRESHOLD, Sample};
use alloc::vec::Vec;

const SEC: i128 = 1_000_000_000;

/// Samples in the fit.
pub const HISTORY: usize = 8;
/// The fit needs samples at least this far apart; before, the frequency
/// stays as it was.
pub const MIN_FIT_SPAN: u64 = 30_000_000_000;
/// The fastest slew: 5000 ppm, so the error built up before the rate is
/// known (64 s at a TCG guest's -700 ppm: 45 ms) is gone in 9 s instead
/// of ntpd's 90 s at 500 ppm; LAN clients polling every 64 s or more see
/// an offset that is gone, not the slew (chrony allows 83333 ppm).
pub const MAX_SLEW_PPB: i64 = 5_000_000;
/// Frequency errors beyond this are not believed (clamped).
pub const MAX_FREQ_PPB: i64 = 2_000_000;

/// The disciplined clock: Unix ns as a function of monotonic ns. It runs
/// at `1 + rate_ppb / 10⁹` from `at` until `slew_until`, then at
/// `1 + freq_ppb / 10⁹`. Continuous and non-decreasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    /// Monotonic ns of the reference point.
    pub at: u64,
    /// Unix ns at `at`.
    pub unix: i64,
    /// Frequency plus slew, until `slew_until`.
    pub rate_ppb: i64,
    pub slew_until: u64,
    /// The counter's rate error: the rate after the slew.
    pub freq_ppb: i64,
}

fn advance(from_mono: u64, from_unix: i64, to_mono: u64, ppb: i64) -> i64 {
    let dt = i128::from(to_mono) - i128::from(from_mono);
    (i128::from(from_unix) + dt + dt * i128::from(ppb) / SEC) as i64
}

impl Clock {
    /// Unix ns at monotonic `mono`.
    pub fn unix_at(&self, mono: u64) -> i64 {
        if mono <= self.slew_until {
            advance(self.at, self.unix, mono, self.rate_ppb)
        } else {
            let end = advance(self.at, self.unix, self.slew_until, self.rate_ppb);
            advance(self.slew_until, end, mono, self.freq_ppb)
        }
    }
}

/// What applying a sample did to the clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correction {
    /// Set outright (first sync, or beyond the step threshold), by ns.
    Step(i64),
    /// Being slewed out, ns.
    Slew(i64),
}

/// A line `offset(mono) = offset + (mono - at) · freq_ppb / 10⁹`.
#[derive(Clone, Copy, Debug)]
struct Fit {
    at: u64,
    offset: i64,
    freq_ppb: i64,
}

impl Fit {
    fn offset_at(&self, mono: u64) -> i64 {
        let dt = i128::from(mono) - i128::from(self.at);
        (i128::from(self.offset) + dt * i128::from(self.freq_ppb) / SEC) as i64
    }
}

#[derive(Clone, Debug, Default)]
pub struct Discipline {
    /// (monotonic ns, offset) of the accepted samples, oldest first.
    samples: Vec<(u64, i64)>,
    freq_ppb: i64,
    fit: Option<Fit>,
    clock: Option<Clock>,
    steps: u64,
}

impl Discipline {
    pub fn new() -> Self {
        Self::default()
    }

    /// The clock to use, once there was a sample.
    pub fn clock(&self) -> Option<Clock> {
        self.clock
    }

    /// The counter's rate error estimated so far (ppb).
    pub fn freq_ppb(&self) -> i64 {
        self.freq_ppb
    }

    /// Steps since start (the first sync counts).
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// The offset the fit expects at `mono`, if there is one.
    pub fn predict(&self, mono: u64) -> Option<i64> {
        self.fit.map(|f| f.offset_at(mono))
    }

    /// Start the history over (new servers); clock and frequency stay.
    pub fn forget_samples(&mut self) {
        self.samples.clear();
        self.fit = None;
    }

    /// Apply a sample at monotonic `now` (at or after `s.at`).
    pub fn add(&mut self, s: &Sample, now: u64) -> Correction {
        if self.predict(s.at).is_some_and(|p| s.offset.abs_diff(p) > STEP_THRESHOLD) {
            self.samples.clear();
        }
        if self.samples.len() == HISTORY {
            self.samples.remove(0);
        }
        self.samples.push((s.at, s.offset));
        let fit = self.fit_line(s);
        self.freq_ppb = fit.freq_ppb;
        self.fit = Some(fit);
        let target = fit.offset_at(now) + now as i64;
        let step = |this: &mut Self, by: i64| {
            this.steps += 1;
            this.clock = Some(Clock { at: now, unix: target, rate_ppb: fit.freq_ppb, slew_until: now, freq_ppb: fit.freq_ppb });
            Correction::Step(by)
        };
        let Some(cur) = self.clock.map(|c| c.unix_at(now)) else {
            return step(self, 0);
        };
        let d = target - cur;
        if d.unsigned_abs() > STEP_THRESHOLD {
            return step(self, d);
        }
        // Slew `d` out at MAX_SLEW_PPB on top of the frequency.
        let len = (u128::from(d.unsigned_abs()) * SEC as u128).div_ceil(MAX_SLEW_PPB as u128) as u64;
        let rate = if len == 0 { fit.freq_ppb } else { fit.freq_ppb + (i128::from(d) * SEC / i128::from(len)) as i64 };
        self.clock = Some(Clock { at: now, unix: cur, rate_ppb: rate, slew_until: now + len, freq_ppb: fit.freq_ppb });
        Correction::Slew(d)
    }

    /// Least squares through the samples; with too short a span, the
    /// newest sample at the old frequency.
    fn fit_line(&self, newest: &Sample) -> Fit {
        let first = self.samples[0].0;
        if self.samples.len() < 2 || newest.at.saturating_sub(first) < MIN_FIT_SPAN {
            return Fit { at: newest.at, offset: newest.offset, freq_ppb: self.freq_ppb };
        }
        // Relative to the newest sample, so the sums stay small.
        let n = self.samples.len() as i128;
        let xs = || self.samples.iter().map(|s| i128::from(s.0) - i128::from(newest.at));
        let ys = || self.samples.iter().map(|s| i128::from(s.1) - i128::from(newest.offset));
        let (mx, my) = (xs().sum::<i128>() / n, ys().sum::<i128>() / n);
        let sxx: i128 = xs().map(|x| (x - mx) * (x - mx)).sum();
        let sxy: i128 = xs().zip(ys()).map(|(x, y)| (x - mx) * (y - my)).sum();
        if sxx == 0 {
            return Fit { at: newest.at, offset: newest.offset, freq_ppb: self.freq_ppb };
        }
        let freq = (sxy * SEC / sxx).clamp(-i128::from(MAX_FREQ_PPB), i128::from(MAX_FREQ_PPB));
        // The line's value at the newest sample.
        let at_newest = my - mx * freq / SEC;
        Fit { at: newest.at, offset: (i128::from(newest.offset) + at_newest) as i64, freq_ppb: freq as i64 }
    }
}
