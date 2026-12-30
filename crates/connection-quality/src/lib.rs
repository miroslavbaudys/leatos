//! Connection quality (docs/connection-quality.md): once a second one ping to the WAN's
//! gateway and one to an address on the internet, over IPv4 and, where the
//! WAN has it, IPv6. When an internet ping stays well above its usual time,
//! or its replies stay away, that is a
//! *problem* (an [`Event`]); what the gateway's ping and the router itself did meanwhile
//! gives its likely [`Cause`].
//!
//! Sans-IO: the kernel (`net::connection_quality`) sends what [`Monitor::round`] asks for,
//! hands in the replies ([`Monitor::reply`]) and the router's own readings
//! ([`Local`]), and logs the events that ended.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// One round of pings, ns; a reply later than this counts as lost.
pub const ROUND_NS: u64 = 1_000_000_000;
/// Calm readings the usual ping is the median of.
const CALM: usize = 120;
/// Calm readings needed before a ping can be called slow.
const CALM_MIN: usize = 10;
/// Slow = this much above the usual ping, µs, and half as much again.
const SLOW_US: u32 = 20_000;
/// Slow rounds of one family that make an event: one lost or late ping alone is
/// normal on any line.
const BEGIN: u32 = 2;
/// Good rounds in a row that end it.
const END: u32 = 3;
/// An event this long, rounds, is the line's new normal: it is closed and
/// the usual ping learned again. So is the gateway's when it was slow or
/// silent for as long, event or not.
const MAX_ROUNDS: u32 = 300;
/// Events kept.
pub const EVENTS: usize = 50;
/// A core busier than this (permille) delays packets.
const CPU_FULL: u16 = 900;
/// The line carries more than this share (permille) of its shaped rate.
const LINE_FULL: u16 = 850;

/// Who is pinged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Gateway = 0,
    /// The internet over IPv4.
    V4 = 1,
    /// The internet over IPv6.
    V6 = 2,
}

pub const TARGETS: [Target; 3] = [Target::Gateway, Target::V4, Target::V6];

/// What a round found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reading {
    /// Not asked (no such target, or the request could not be sent).
    #[default]
    None,
    Lost,
    Us(u32),
}

/// A round's readings, by [`Target`].
pub type Sample = [Reading; 3];

/// The router's own state over the round that ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Local {
    /// How long pings waited in the WAN's send queue on average, µs.
    pub queue_us: u32,
    /// The busiest core that forwards packets, permille.
    pub cpu: u16,
    /// The WAN's download and upload, permille of their shaped rates
    /// (0: not shaped, not known).
    pub down: u16,
    pub up: u16,
}

/// The likely cause of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// A core that forwards packets had no time left.
    Cpu,
    /// The pings waited in the router's own queue.
    Queue,
    /// The gateway was slow too, and the line nearly full.
    LineFull,
    /// The gateway was slow too, the line had room.
    Isp,
    /// The gateway answered as usual: beyond it.
    Beyond,
    /// Slow, and the gateway never answers pings: the line, the ISP or
    /// beyond.
    Outside,
    /// The WAN itself went down.
    WanDown,
}

impl Cause {
    /// The name in `/api/status` and the log.
    pub fn name(self) -> &'static str {
        match self {
            Cause::Cpu => "cpu",
            Cause::Queue => "queue",
            Cause::LineFull => "line-full",
            Cause::Isp => "isp",
            Cause::Beyond => "beyond",
            Cause::Outside => "outside",
            Cause::WanDown => "wan-down",
        }
    }
}

/// One address family's part in an event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Family {
    /// Its slow rounds, and those without a reply.
    pub slow: u32,
    pub lost: u32,
    /// The usual ping then, and the worst one, µs (0: every reply lost).
    pub usual_us: u32,
    pub worst_us: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    /// Counts up from 1.
    pub id: u32,
    /// When its first slow ping was sent, ns.
    pub start_ns: u64,
    /// Rounds from the first slow one to the last.
    pub rounds: u32,
    /// IPv4, IPv6: `None` = not affected.
    pub families: [Option<Family>; 2],
    pub cause: Cause,
}

#[derive(Default)]
struct Probe {
    present: bool,
    /// The request under way: sequence number, sent at, answered at.
    sent: Option<(u16, u64, Option<u64>)>,
    /// Recent readings outside events, µs.
    calm: VecDeque<u32>,
}

impl Probe {
    fn usual(&self) -> Option<u32> {
        if self.calm.len() < CALM_MIN {
            return None;
        }
        let mut v: Vec<u32> = self.calm.iter().copied().collect();
        v.sort_unstable();
        Some(v[v.len() / 2])
    }

    fn take(&mut self) -> Reading {
        match self.sent.take() {
            None => Reading::None,
            Some((_, at, Some(back))) if back.saturating_sub(at) <= ROUND_NS => {
                Reading::Us((back.saturating_sub(at) / 1000) as u32)
            }
            Some(_) => Reading::Lost,
        }
    }

    fn learn(&mut self, r: Reading) {
        if let Reading::Us(us) = r {
            if self.calm.len() == CALM {
                self.calm.pop_front();
            }
            self.calm.push_back(us);
        }
    }
}

/// Lost, or well above `usual` (`None`: not known, never slow).
fn is_slow(r: Reading, usual: Option<u32>) -> bool {
    match (r, usual) {
        (_, None) | (Reading::None, _) => false,
        (Reading::Lost, _) => true,
        (Reading::Us(us), Some(u)) => us > u.saturating_add(SLOW_US.max(u / 2)),
    }
}

/// An event under way, with sums over its slow rounds.
#[derive(Default)]
struct Open {
    start_ns: u64,
    rounds: u32,
    /// Rounds up to the last slow one.
    upto: u32,
    /// Rounds with a slow family, and those of them with a late reply.
    slow: u32,
    answered: u32,
    families: [Family; 2],
    /// Good rounds since.
    good: u32,
    /// Time above the usual ping, over the answered slow rounds, µs.
    excess_us: u64,
    queue_us: u64,
    /// Slow rounds with a full core, a nearly full line, a slow gateway.
    cpu: u32,
    full: u32,
    gateway: u32,
    /// The gateway usually answers.
    gateway_known: bool,
}

impl Open {
    /// One family was slow often enough: more than a ping that got lost.
    fn is_event(&self) -> bool {
        self.families.iter().any(|f| f.slow >= BEGIN)
    }

    fn cause(&self) -> Cause {
        let most = |n: u32| n * 2 >= self.slow;
        // Its own queue: at least half of what the pings were late, unless
        // most were lost: those say nothing of the queue.
        if most(self.answered) && self.queue_us * 2 >= self.excess_us {
            return Cause::Queue;
        }
        if most(self.cpu) {
            return Cause::Cpu;
        }
        match (self.gateway_known, most(self.gateway), most(self.full)) {
            (true, true, true) | (false, _, true) => Cause::LineFull,
            (true, true, false) => Cause::Isp,
            (true, false, _) => Cause::Beyond,
            (false, _, false) => Cause::Outside,
        }
    }

    fn event(&self, id: u32) -> Event {
        Event {
            id,
            start_ns: self.start_ns,
            rounds: self.upto,
            families: self.families.map(|f| Some(f).filter(|f| f.slow >= BEGIN)),
            cause: self.cause(),
        }
    }
}

/// Requests to send now: (target, sequence number).
pub type Ask = [Option<(Target, u16)>; 3];

#[derive(Default)]
pub struct Monitor {
    probes: [Probe; 3],
    seq: u16,
    /// The round under way began, ns.
    began: Option<u64>,
    last: Sample,
    /// Rounds in a row with a slow gateway.
    gateway_slow: u32,
    open: Option<Open>,
    events: VecDeque<Event>,
    ids: u32,
}

impl Monitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// The targets there are. A target that comes, goes or changes
    /// starts without a usual ping. Without any way to the internet left an
    /// event under way ends: the WAN is down.
    pub fn set_target(&mut self, t: Target, present: bool) -> Option<Event> {
        self.probes[t as usize] = Probe { present, ..Default::default() };
        self.last[t as usize] = Reading::None;
        if t == Target::Gateway {
            self.gateway_slow = 0;
        }
        if self.probes[1..].iter().any(|p| p.present) {
            return None;
        }
        let open = self.open.take().filter(Open::is_event)?;
        self.ids += 1;
        let mut e = open.event(self.ids);
        e.cause = Cause::WanDown;
        self.keep(e);
        Some(e)
    }

    /// When the next round is due, ns; `None`: nobody to ping.
    pub fn next_round(&self) -> Option<u64> {
        self.probes.iter().any(|p| p.present).then(|| self.began.map_or(0, |b| b.saturating_add(ROUND_NS)))
    }

    /// The round ends (its readings: [`Self::last`]) and the next begins at
    /// `now`: the requests to send, each reported with [`Self::sent`]; and
    /// the event that ended with it. `local`: the router during the round.
    pub fn round(&mut self, now: u64, local: Local) -> (Ask, Option<Event>) {
        let ended = self.began.and_then(|began| self.finish(began, local));
        self.began = Some(now);
        self.seq = self.seq.wrapping_add(1);
        (TARGETS.map(|t| self.probes[t as usize].present.then_some((t, self.seq))), ended)
    }

    /// The request with `seq` left at `now`.
    pub fn sent(&mut self, t: Target, seq: u16, now: u64) {
        self.probes[t as usize].sent = Some((seq, now, None));
    }

    /// A reply arrived at `at`; one to an older request is ignored.
    pub fn reply(&mut self, t: Target, seq: u16, at: u64) {
        if let Some((s, _, back @ None)) = &mut self.probes[t as usize].sent
            && *s == seq
        {
            *back = Some(at);
        }
    }

    fn finish(&mut self, began: u64, local: Local) -> Option<Event> {
        let s = [self.probes[0].take(), self.probes[1].take(), self.probes[2].take()];
        self.last = s;
        let usual = [self.probes[0].usual(), self.probes[1].usual(), self.probes[2].usual()];
        let slow = [0, 1, 2].map(|i| is_slow(s[i], usual[i]));
        let any = slow[1] || slow[2];
        // The gateway's too: some answer pings late when busy, alone.
        for i in [0, 1, 2] {
            if !slow[i] && !(i == 0 && any) {
                self.probes[i].learn(s[i]);
            }
        }
        if slow[0] {
            self.gateway_slow += 1;
        } else if s[0] != Reading::None {
            self.gateway_slow = 0;
        }
        if self.gateway_slow >= MAX_ROUNDS {
            self.gateway_slow = 0;
            self.probes[0].calm.clear();
        }
        if self.open.is_none() && any {
            self.open = Some(Open { start_ns: began, gateway_known: usual[0].is_some(), ..Default::default() });
        }
        let o = self.open.as_mut()?;
        o.rounds += 1;
        if any {
            o.good = 0;
            o.slow += 1;
            o.upto = o.rounds;
            let mut excess = None;
            for (i, f) in (1..).zip(&mut o.families) {
                if !slow[i] {
                    continue;
                }
                f.slow += 1;
                f.usual_us = usual[i].unwrap_or(0);
                match s[i] {
                    Reading::Us(us) => {
                        f.worst_us = f.worst_us.max(us);
                        excess = excess.max(Some(us.saturating_sub(f.usual_us)));
                    }
                    _ => f.lost += 1,
                }
            }
            if let Some(us) = excess {
                o.answered += 1;
                o.excess_us += u64::from(us);
                o.queue_us += u64::from(local.queue_us);
            }
            o.cpu += u32::from(local.cpu >= CPU_FULL);
            o.full += u32::from(local.down.max(local.up) >= LINE_FULL);
            o.gateway += u32::from(slow[0]);
        } else if s[1..].iter().any(|r| matches!(r, Reading::Us(_))) {
            o.good += 1;
        }
        // Else no request could be sent, which says nothing.
        if !o.is_event() {
            // One slow ping, then a good one (or none for long): nothing.
            if o.good > 0 || o.rounds >= MAX_ROUNDS {
                self.open = None;
            }
            return None;
        }
        let forever = o.rounds >= MAX_ROUNDS;
        if o.good < END && !forever {
            return None;
        }
        self.ids += 1;
        let e = o.event(self.ids);
        self.open = None;
        if forever {
            self.probes.iter_mut().for_each(|p| p.calm.clear());
        }
        self.keep(e);
        Some(e)
    }

    fn keep(&mut self, e: Event) {
        if self.events.len() == EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    /// The last finished round.
    pub fn last(&self) -> Sample {
        self.last
    }

    /// The usual ping, µs; `None` while learning it, or without replies.
    pub fn usual(&self, t: Target) -> Option<u32> {
        self.probes[t as usize].usual()
    }

    /// The event under way, as far as it is known.
    pub fn current(&self) -> Option<Event> {
        self.open.as_ref().filter(|o| o.is_event()).map(|o| o.event(self.ids + 1))
    }

    /// Ended events, oldest first.
    pub fn events(&self) -> impl DoubleEndedIterator<Item = &Event> {
        self.events.iter()
    }
}

#[cfg(test)]
mod tests;
