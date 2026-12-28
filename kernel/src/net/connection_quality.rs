//! Connection quality (`[connection_quality]`, docs/connection-quality.md): once a second an
//! ICMP echo to the WAN's gateway and one to the internet over IPv4 and,
//! while the WAN has a global IPv6 address, over IPv6, sent through the WAN's queue like a game's packets; the verdicts are
//! `connection_quality`'s. Runs in `svc`, but the replies' times are the
//! datapath's (`local::Pong::at_ns`), so a busy `svc` does not count.

use crate::cpuload::{self, Ring};
use crate::net::datapath::{WAN, now_ns};
use crate::net::local;
use crate::net::shared::Shared;
use crate::{config, println, smp};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::Ordering;
use connection_quality::{Event, Family, Local, Monitor, Reading, Sample, TARGETS};
use spin::Mutex;

/// No ping for this long after the WAN came up: few packets may wait for the
/// gateway's address (`fwd::neigh::MAX_PENDING`), and ours would push out the
/// boot check's and the clients'.
const SETTLE_NS: u64 = 3_000_000_000;
/// The echo identifiers by target (`svc`'s boot check has 0x22b).
const IDENTS: [u16; 3] = [0x22c, 0x22d, 0x22e];
/// Whom to ping, by target.
type Addrs = [Option<IpAddr>; 3];

/// What the status shows; `None`: off.
static STATE: Mutex<Option<State>> = Mutex::new(None);

struct State {
    targets: Addrs,
    /// One per second, with the CPU load's ticks ([`sample`]).
    history: Ring<Sample>,
    last: Sample,
    usual: [Option<u32>; 3],
    current: Option<Event>,
    /// Newest first.
    events: Vec<Event>,
}

pub struct ConnectionQuality {
    monitor: Monitor,
    /// The setting it runs with.
    internet: Option<(Ipv4Addr, Ipv6Addr)>,
    /// Pinged now (`None`: no such way out).
    targets: Addrs,
    /// When the first ping may go ([`SETTLE_NS`]).
    start_ns: u64,
    /// The WAN queue's ping delay sums at the last round.
    delay: (u64, u64),
}

impl ConnectionQuality {
    pub fn new() -> Self {
        IDENTS.into_iter().for_each(local::ping_bind);
        Self { monitor: Monitor::new(), internet: None, targets: [None; 3], start_ns: 0, delay: (0, 0) }
    }

    /// When [`Self::step`] has something to do next (`now_ns`).
    pub fn next_ns(&self) -> Option<u64> {
        self.monitor.next_round().map(|at| at.max(self.start_ns))
    }

    pub fn step(&mut self, sh: &Shared, gateway: Option<Ipv4Addr>) {
        let internet = config::connection_targets();
        if internet != self.internet {
            // Turned on or off, or another address: from the start.
            self.monitor = Monitor::new();
            self.targets = [None; 3];
            self.internet = internet;
            match internet {
                Some((a, b)) => println!("  connection      : watching the gateway, {a} and, with IPv6, {b}"),
                None => println!("  connection      : off"),
            }
            *STATE.lock() = internet.map(|_| State {
                targets: [None; 3],
                history: Ring::new([Reading::None; 3]),
                last: [Reading::None; 3],
                usual: [None; 3],
                current: None,
                events: Vec::new(),
            });
        }
        let Some((v4, v6)) = internet else { return };
        let up = crate::net::svc::DHCP_OK.load(Ordering::Acquire);
        // A link-local address alone reaches nobody out there.
        let up6 = config::wan6().is_some_and(|w| w.addr.is_some());
        let want: Addrs =
            [gateway.filter(|_| up).map(IpAddr::V4), up.then_some(IpAddr::V4(v4)), up6.then_some(IpAddr::V6(v6))];
        if self.targets == [None; 3] && want != [None; 3] {
            self.start_ns = now_ns() + SETTLE_NS;
        }
        for t in TARGETS {
            let i = t as usize;
            if want[i] != self.targets[i] {
                self.targets[i] = want[i];
                if let Some(e) = self.monitor.set_target(t, want[i].is_some()) {
                    log(&e);
                }
                self.publish();
            }
        }
        for t in TARGETS {
            let i = t as usize;
            while let Some(p) = local::ping_recv(IDENTS[i]) {
                if self.targets[i] == Some(p.from) {
                    self.monitor.reply(t, p.seq, p.at_ns);
                }
            }
        }
        if self.monitor.next_round().is_none_or(|at| now_ns() < at.max(self.start_ns)) {
            return;
        }
        let around = self.around(sh);
        let (ask, ended) = self.monitor.round(now_ns(), around);
        if let Some(e) = ended {
            log(&e);
        }
        for (t, seq) in ask.into_iter().flatten() {
            let i = t as usize;
            let Some(dst) = self.targets[i] else { continue };
            let Some(src) = local::source(WAN, dst) else { continue };
            let at = now_ns();
            if local::send_echo(sh, WAN, src, dst, IDENTS[i], seq, b"leatos ping") {
                self.monitor.sent(t, seq, at);
            }
        }
        self.publish();
    }

    /// The router during the last round.
    fn around(&mut self, sh: &Shared) -> Local {
        let wan = &sh.ports[0];
        let (delay, up_kbit) = {
            let q = wan.qdisc.lock();
            (q.inner().delay, q.rate().map(|r| r.bits_per_sec / 1000))
        };
        let down_kbit = sh.ingress.lock().rate().map(|r| r.bits_per_sec / 1000);
        let pings = delay.echo_pkts.saturating_sub(self.delay.0);
        let waited = delay.echo_us.saturating_sub(self.delay.1);
        self.delay = (delay.echo_pkts, delay.echo_us);
        let (mut rx, mut tx) = (0, 0);
        wan.rates.for_each_since(wan.rates.written().saturating_sub(1), |r, t| (rx, tx) = (r, t));
        let share = |now: u32, of: Option<u64>| {
            of.and_then(|of| (u64::from(now) * 1000).checked_div(of)).map_or(0, |p| p.min(u64::from(u16::MAX)) as u16)
        };
        let cpu = forwarding_busy(sh.ports.len());
        Local {
            queue_us: waited.checked_div(pings).unwrap_or(0).min(u64::from(u32::MAX)) as u32,
            cpu,
            down: share(rx, down_kbit),
            up: share(tx, up_kbit),
        }
    }

    fn publish(&self) {
        if let Some(s) = STATE.lock().as_mut() {
            s.targets = self.targets;
            s.last = self.monitor.last();
            s.usual = TARGETS.map(|t| self.monitor.usual(t));
            s.current = self.monitor.current();
            s.events = self.monitor.events().rev().copied().collect();
        }
    }
}

/// How busy the busiest core that forwards packets was in the last second,
/// permille: a busy `svc` on its own core delays none.
pub fn forwarding_busy(ports: usize) -> u16 {
    let tick = cpuload::tick();
    let lay = crate::net::stack::layout(ports, smp::online());
    let mut cpu = 0;
    for core in [lay.down, lay.up] {
        cpuload::history(core, tick.saturating_sub(1), tick, |s| cpu = cpu.max(s.busy));
    }
    cpu
}

fn log(e: &Event) {
    let mut who = String::new();
    for (name, f) in ["IPv4", "IPv6"].iter().zip(e.families) {
        if let Some(f) = f {
            let _ = write!(
                who,
                "{name} ping {} ms, usually {} ms, {} lost; ",
                f.worst_us / 1000,
                f.usual_us / 1000,
                f.lost
            );
        }
    }
    println!(
        "  connection      : {} s ago, for {} s: {who}{}",
        now_ns().saturating_sub(e.start_ns) / 1_000_000_000,
        e.rounds,
        e.cause.name()
    );
}

/// The last round into the history at tick `t` (the CPU load's sampler).
pub fn sample(t: u64) {
    if let Some(s) = STATE.lock().as_mut() {
        let last = s.last;
        s.history.push(last, t);
    }
}

fn or_null<T: core::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "null".into(), |v| format!("{v}"))
}

/// `null`: not asked; -1: lost; else µs.
fn reading(r: Reading) -> Option<i64> {
    match r {
        Reading::None => None,
        Reading::Lost => Some(-1),
        Reading::Us(us) => Some(i64::from(us)),
    }
}

fn event_json(e: &Event) -> String {
    let family = |f: Option<Family>| {
        or_null(f.map(|f| format!("{{\"usual_us\":{},\"worst_us\":{},\"lost\":{}}}", f.usual_us, f.worst_us, f.lost)))
    };
    format!(
        "{{\"id\":{},\"at_s\":{},\"secs\":{},\"v4\":{},\"v6\":{},\"cause\":\"{}\"}}",
        e.id,
        e.start_ns / 1_000_000_000,
        e.rounds,
        family(e.families[0]),
        family(e.families[1]),
        e.cause.name()
    )
}

/// `/api/status` `connection`: `null` while off. Triples are [gateway, internet
/// over IPv4, over IPv6]; `history_us` as the CPU load's (`since`,
/// `upto`); `at_s` is uptime.
pub fn status_json(since: u64, upto: u64) -> String {
    let guard = STATE.lock();
    let Some(s) = guard.as_ref() else { return "null".into() };
    let triple = |v: [String; 3]| format!("[{}]", v.join(","));
    let mut hist = String::new();
    s.history.for_each_since(since, upto, |r| {
        let _ = write!(hist, "{}{}", if hist.is_empty() { "" } else { "," }, triple(r.map(|r| or_null(reading(r)))));
    });
    let events: Vec<String> = s.events.iter().map(event_json).collect();
    format!(
        "{{\"targets\":{},\"usual_us\":{},\"current\":{},\"events\":[{}],\"history_us\":[{hist}]}}",
        triple(s.targets.map(|a| or_null(a.map(|a| format!("\"{a}\""))))),
        triple(s.usual.map(or_null)),
        or_null(s.current.as_ref().map(event_json)),
        events.join(",")
    )
}
