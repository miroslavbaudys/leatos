//! SNTP client (RFC 4330; RFC 5905 client mode): a wall clock from NTP
//! servers, at the right rate and without steps once synced.
//!
//! - [`packet`]: the 48-byte request and the checks on a reply
//! - [`Client`]: when to ask whom, and which answer to believe
//! - [`discipline`]: the counter's rate error from the samples, and the
//!   [`Clock`] that slews instead of stepping
//! - [`server`]: replies to the LAN's clients from that clock
//!
//! Sans-IO: the caller passes in monotonic time (`now`, ns since boot),
//! sends the [`Request`]s that [`Client::poll`] returns, feeds replies to
//! [`Client::handle`], and after each [`Client::take_update`] uses
//! [`Client::clock`]: Unix ns as a function of monotonic ns.
//!
//! `#![no_std]` + `alloc`, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod discipline;
pub mod packet;
pub mod server;

pub use discipline::{Clock, Correction};

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

const SEC: u64 = 1_000_000_000;

/// Requests in one burst (the best of them is taken).
pub const BURST: u32 = 4;
/// Spacing of the requests in a burst.
pub const BURST_SPACING: u64 = 2 * SEC;
/// A request without a reply after this counts as lost.
pub const TIMEOUT: u64 = 3 * SEC;
/// Poll interval after a sync, doubled up to [`MAX_INTERVAL`] while the
/// samples agree.
pub const MIN_INTERVAL: u64 = 64 * SEC;
pub const MAX_INTERVAL: u64 = 1024 * SEC;
/// A sample further than this from the current estimate starts a new burst.
pub const STEP_THRESHOLD: u64 = 128_000_000;
/// After a burst without any answer: wait this long, doubling up to
/// [`MIN_INTERVAL`].
pub const RETRY_MIN: u64 = 8 * SEC;
/// Lost or rejected replies in a row before moving to the next server.
pub const FAILS_PER_SERVER: u32 = 2;
/// In steady state a sample whose delay exceeds twice the floor (the
/// lowest delay since the last burst) plus this is skipped (queueing on a
/// loaded line skews the offset by up to half the extra delay)…
pub const DELAY_SLACK: u64 = 5_000_000;
/// … unless this many in a row were skipped: the path got slower, and the
/// next one is taken with its delay as the new floor.
pub const MAX_SKIPPED: u32 = 3;
/// A server that refused us (`DENY`, `RSTR`) is not asked for this long
/// (RFC 4330 §8 says to stop; an address may get another owner).
pub const DENIED_FOR: u64 = 24 * 3600 * SEC;
/// Servers remembered as resting (told to ask less, or not at all).
const MAX_RESTING: usize = 16;
/// How far the server's two times may contradict each other and our round
/// trip (clocks of coarse resolution) before the reply is refused.
const TIMES_SLACK: i64 = 1_000_000;

/// One datagram to send to `server` (UDP port [`packet::PORT`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<A> {
    pub server: A,
    pub data: [u8; packet::LEN],
}

/// One measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Unix time in ns at monotonic 0.
    pub offset: i64,
    /// Round-trip delay through the network, ns.
    pub delay: u64,
    pub stratum: u8,
    /// Monotonic time of the reply.
    pub at: u64,
    /// The server's leap indicator, root delay and root dispersion (ns):
    /// what the LAN server passes on (`server::Source`).
    pub leap: u8,
    pub root_delay: u64,
    pub root_dispersion: u64,
}

impl Sample {
    /// From the four timestamps: `t1`/`t4` local monotonic ns (sent,
    /// received), `t2`/`t3` server Unix ns (received, sent).
    pub fn from_times(t1: u64, t2: i64, t3: i64, t4: u64, stratum: u8) -> Self {
        let (t1, t4) = (t1 as i128, t4 as i128);
        let (t2, t3) = (t2 as i128, t3 as i128);
        let offset = ((t2 - t1) + (t3 - t4)) / 2;
        let delay = ((t4 - t1) - (t3 - t2)).max(0);
        Sample {
            offset: offset as i64,
            delay: delay as u64,
            stratum,
            at: t4 as u64,
            leap: 0,
            root_delay: 0,
            root_dispersion: 0,
        }
    }
}

/// What the client reports for the status page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status<A> {
    /// The last sample applied, if any.
    pub synced: Option<Sample>,
    /// The server that sample came from.
    pub server: Option<A>,
    /// Current poll interval (ns).
    pub interval: u64,
    pub sent: u64,
    pub received: u64,
    pub rejected: u64,
    pub lost: u64,
    /// Steady samples skipped for their delay.
    pub skipped: u64,
    /// The counter's rate error (ppb), see [`discipline`].
    pub freq_ppb: i64,
    /// The last correction applied.
    pub correction: Option<Correction>,
    /// Steps of the clock (the first sync counts).
    pub steps: u64,
}

#[derive(Clone, Copy, Debug)]
struct Pending<A> {
    server: A,
    cookie: u64,
    sent: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Collecting `BURST` attempts; `left` still to send.
    Burst { left: u32 },
    /// Synced: one request per interval.
    Steady,
}

pub struct Client<A> {
    servers: Vec<A>,
    cur: usize,
    fails: u32,
    pending: Option<Pending<A>>,
    phase: Phase,
    best: Option<(Sample, A)>,
    next_at: u64,
    interval: u64,
    retry: u64,
    /// Random numbers for the request cookies.
    rand: fn() -> u64,
    /// Servers not to be asked until then.
    resting: Vec<(A, u64)>,
    /// How long the next `RATE` makes a server rest.
    rest: u64,
    synced: Option<(Sample, A)>,
    /// The sample the clock follows: `synced`, or from before a restart.
    last: Option<(Sample, A)>,
    update: Option<Sample>,
    sent: u64,
    received: u64,
    rejected: u64,
    lost: u64,
    skipped: u64,
    skipped_run: u32,
    delay_floor: Option<u64>,
    disc: discipline::Discipline,
    correction: Option<Correction>,
}

impl<A: Copy + PartialEq> Client<A> {
    /// A client without servers. `rand` makes the request cookies: a server
    /// sees its own, so they must not tell the next one's.
    pub fn new(rand: fn() -> u64) -> Self {
        Client {
            servers: Vec::new(),
            cur: 0,
            fails: 0,
            pending: None,
            phase: Phase::Burst { left: BURST },
            best: None,
            next_at: 0,
            interval: MIN_INTERVAL,
            retry: RETRY_MIN,
            rand,
            resting: Vec::new(),
            rest: MIN_INTERVAL,
            synced: None,
            last: None,
            update: None,
            sent: 0,
            received: 0,
            rejected: 0,
            lost: 0,
            skipped: 0,
            skipped_run: 0,
            delay_floor: None,
            disc: discipline::Discipline::new(),
            correction: None,
        }
    }

    /// Replace the server list (resolved addresses, in preference order).
    /// A request in flight to a server no longer listed is forgotten, and
    /// so is a burst whose best sample came from one: an outage may have
    /// passed since. The sync state is kept.
    pub fn set_servers(&mut self, servers: &[A]) {
        if self.servers.as_slice() == servers {
            return;
        }
        let current = self.servers.get(self.cur).copied();
        self.servers = servers.to_vec();
        self.cur = current
            .and_then(|c| servers.iter().position(|&s| s == c))
            .unwrap_or(0);
        if self
            .pending
            .is_some_and(|p| !servers.contains(&p.server))
        {
            self.pending = None;
        }
        if self.best.is_some_and(|(_, a)| !servers.contains(&a)) {
            self.best = None;
            self.phase = Phase::Burst { left: BURST };
        }
    }

    pub fn servers(&self) -> &[A] {
        &self.servers
    }

    /// Forget the sync and start over with a burst (new config). The
    /// clock and its frequency stay (no step for a small difference), and
    /// so does the sample it follows ([`Self::last`]).
    pub fn restart(&mut self, now: u64) {
        let (servers, last) = (core::mem::take(&mut self.servers), self.last);
        let mut disc = core::mem::take(&mut self.disc);
        disc.forget_samples();
        *self = Self::new(self.rand);
        self.servers = servers;
        self.last = last;
        self.disc = disc;
        self.next_at = now;
    }

    /// The disciplined clock, once synced.
    pub fn clock(&self) -> Option<Clock> {
        self.disc.clock()
    }

    /// The sample [`Self::clock`] follows and its server, also after a
    /// [`Self::restart`]: what to tell the LAN's clients.
    pub fn last(&self) -> Option<(Sample, A)> {
        self.last
    }

    fn apply(&mut self, s: Sample, from: A, now: u64) {
        self.correction = Some(self.disc.add(&s, now));
        self.synced = Some((s, from));
        self.last = self.synced;
        self.update = Some(s);
    }

    fn cookie(&mut self) -> u64 {
        // Never 0: a zero origin timestamp means "none" in the protocol.
        (self.rand)().max(1)
    }

    /// The server to ask at `now`, from the current one on: its index.
    fn askable(&self, now: u64) -> Option<usize> {
        let n = self.servers.len();
        (0..n)
            .map(|i| (self.cur + i) % n)
            .find(|&i| !self.resting.iter().any(|&(a, until)| a == self.servers[i] && now < until))
    }

    /// `server` told us (kiss-o'-death) to ask less often or not at all:
    /// it rests, and the next one is asked. With no other the round is over.
    fn told(&mut self, server: A, code: [u8; 4], now: u64) {
        let rest = if code == *b"RATE" {
            let r = self.rest;
            self.rest = (r * 2).min(MAX_INTERVAL);
            r
        } else {
            DENIED_FOR
        };
        self.resting.retain(|&(a, until)| a != server && now < until);
        if self.resting.len() >= MAX_RESTING {
            self.resting.remove(0);
        }
        self.resting.push((server, now.saturating_add(rest)));
        self.fails = 0;
        if self.askable(now).is_none()
            && let Phase::Burst { left } = &mut self.phase
        {
            *left = 0;
        }
    }

    /// A request that failed (lost, rejected).
    fn failed(&mut self) {
        self.fails += 1;
        if self.fails >= FAILS_PER_SERVER && !self.servers.is_empty() {
            self.fails = 0;
            self.cur = (self.cur + 1) % self.servers.len();
        }
    }

    /// One attempt of the current round is over (answered or not).
    fn attempt_done(&mut self, now: u64) {
        match self.phase {
            Phase::Burst { left: 0 } => self.finish_burst(now),
            Phase::Burst { .. } => {}
            Phase::Steady => self.next_at = now.saturating_add(self.interval),
        }
    }

    fn finish_burst(&mut self, now: u64) {
        match self.best.take() {
            Some((s, a)) => {
                self.delay_floor = Some(s.delay);
                self.apply(s, a, now);
                self.phase = Phase::Steady;
                self.interval = MIN_INTERVAL;
                self.retry = RETRY_MIN;
                self.next_at = now.saturating_add(self.interval);
            }
            None => {
                // Nobody answered: try again later, then with longer waits.
                self.phase = Phase::Burst { left: BURST };
                self.next_at = now.saturating_add(self.retry);
                self.retry = (self.retry * 2).min(MIN_INTERVAL);
            }
        }
    }

    /// Time has passed: a request to send, if one is due. Call again
    /// until it returns `None`.
    pub fn poll(&mut self, now: u64) -> Option<Request<A>> {
        if let Some(p) = self.pending
            && now >= p.sent.saturating_add(TIMEOUT)
        {
            self.pending = None;
            self.lost += 1;
            self.failed();
            self.attempt_done(now);
        }
        if self.pending.is_some() || now < self.next_at {
            return None;
        }
        self.cur = self.askable(now)?;
        if let Phase::Burst { left } = &mut self.phase {
            *left = left.saturating_sub(1);
            self.next_at = now.saturating_add(BURST_SPACING);
        }
        let server = self.servers[self.cur];
        let cookie = self.cookie();
        self.pending = Some(Pending {
            server,
            cookie,
            sent: now,
        });
        self.sent += 1;
        Some(Request {
            server,
            data: packet::request(cookie),
        })
    }

    /// A datagram from `from` (source port [`packet::PORT`]) arrived.
    /// Anything that is not the reply to the request in flight is ignored.
    pub fn handle(&mut self, from: A, data: &[u8], now: u64) {
        let Some(p) = self.pending else { return };
        if from != p.server {
            return;
        }
        let reply = match packet::parse_reply(data, p.cookie) {
            // Its clock was set in between, or it is broken: the least delay
            // of all, and a wrong time.
            Ok(r) if {
                let held = i128::from(r.transmit) - i128::from(r.receive);
                let (slack, trip) = (i128::from(TIMES_SLACK), i128::from(now.saturating_sub(p.sent)));
                held < -slack || held > trip + slack
            } =>
            {
                self.pending = None;
                self.rejected += 1;
                self.failed();
                self.attempt_done(now);
                return;
            }
            Ok(r) => r,
            // Not an answer to our request (spoofed or stale): keep waiting.
            Err(packet::Reject::Short | packet::Reject::Mode | packet::Reject::Origin) => return,
            Err(why) => {
                self.pending = None;
                self.rejected += 1;
                match why {
                    packet::Reject::Kiss(code @ (packet::RATE | packet::DENY | packet::RSTR)) => self.told(p.server, code, now),
                    _ => self.failed(),
                }
                self.attempt_done(now);
                return;
            }
        };
        self.pending = None;
        self.received += 1;
        self.fails = 0;
        let s = Sample {
            leap: reply.leap,
            root_delay: reply.root_delay,
            root_dispersion: reply.root_dispersion,
            ..Sample::from_times(p.sent, reply.receive, reply.transmit, now, reply.stratum)
        };
        match self.phase {
            Phase::Burst { .. } => {
                if self.best.is_none_or(|(b, _)| s.delay < b.delay) {
                    self.best = Some((s, from));
                }
            }
            Phase::Steady => {
                // Against the fit's prediction: with a rate error the
                // offsets drift, and that is no jump.
                let expect = self.disc.predict(s.at).or(self.synced.map(|(c, _)| c.offset)).unwrap_or(s.offset);
                let slow = self.delay_floor.is_some_and(|m| s.delay > 2 * m + DELAY_SLACK);
                // Off by what the extra delay alone can do is no jump.
                let by_delay = self.delay_floor.map_or(0, |m| s.delay.saturating_sub(m) / 2) + DELAY_SLACK;
                if slow && s.offset.abs_diff(expect) <= by_delay.max(STEP_THRESHOLD) && self.skipped_run < MAX_SKIPPED {
                    self.skipped += 1;
                    self.skipped_run += 1;
                } else if s.offset.abs_diff(expect) <= STEP_THRESHOLD {
                    let floor = if slow { s.delay } else { self.delay_floor.map_or(s.delay, |m| m.min(s.delay)) };
                    self.delay_floor = Some(floor);
                    self.skipped_run = 0;
                    self.apply(s, from, now);
                    self.interval = (self.interval * 2).min(MAX_INTERVAL);
                } else {
                    // A jump: measure again carefully before believing it.
                    self.phase = Phase::Burst { left: BURST };
                    self.interval = MIN_INTERVAL;
                    self.next_at = now;
                    return;
                }
            }
        }
        self.attempt_done(now);
    }

    /// A new estimate to apply (Unix ns at monotonic 0), once per change.
    pub fn take_update(&mut self) -> Option<Sample> {
        self.update.take()
    }

    /// When [`Self::poll`] must run next (monotonic ns), if ever.
    pub fn next_deadline(&self) -> Option<u64> {
        if let Some(p) = self.pending {
            return Some(p.sent.saturating_add(TIMEOUT));
        }
        // Nobody to ask: when the first may be asked again.
        let free = self.servers.iter().map(|s| self.resting.iter().find(|(a, _)| a == s).map_or(0, |r| r.1)).min()?;
        Some(self.next_at.max(free))
    }

    pub fn status(&self) -> Status<A> {
        Status {
            synced: self.synced.map(|(s, _)| s),
            server: self.synced.map(|(_, a)| a),
            interval: self.interval,
            sent: self.sent,
            received: self.received,
            rejected: self.rejected,
            lost: self.lost,
            skipped: self.skipped,
            freq_ppb: self.disc.freq_ppb(),
            correction: self.correction,
            steps: self.disc.steps(),
        }
    }
}
