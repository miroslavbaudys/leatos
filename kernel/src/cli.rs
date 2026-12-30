//! The serial CLI (M8): status and config editing on the console, for
//! when the network is not an option (`crates/cli`: line editor + parser).
//!
//! Runs inside the services task (`net::svc`), like the web interface:
//! [`Cli::step`] reads what the UART's RX interrupt put in the console's
//! ring (`console::read_byte`; a pasted config does not outrun the 16-byte
//! FIFO), echoes, and runs each finished line before reading on, so
//! command output follows its line. The FIFO is also polled (every 50 ms,
//! every 2 ms for 2 s after polling found input): the fallback without an
//! interrupt. The services task does what needs the store or a reboot
//! ([`CliAction`]).
//!
//! **Console use**: the console knows the CLI's line (`console::prompt`,
//! `console::echo`) and redraws it after other output. Once the CLI is
//! ready, boot is over (`console::boot_done`: the boot log, `log boot`,
//! closes) and log messages go to the RAM log (the `log` command), and
//! only there unless the boot argument `log=console` keeps them on the UART
//! too (tests); the CLI's own output always goes to the UART, never into
//! the log (`console::cli_output`).
//!
//! Config edits are TOML assignments on a pending copy of the stored
//! config (`config::schema::Config::with_assignment`). `config save`
//! validates, stores and applies it like a web save; changes the web
//! interface would boot as a trial (LAN address, management) are saved
//! for good and reboot: on the console nobody locks themselves out.
//!
//! No authentication: the serial port is physical access.

use crate::config::{self, schema};
use crate::console;
use crate::net::services::LanServices;
use crate::net::shared::Shared;
use crate::net::svc::HostIf;
use crate::{print, println, timer, wallclock};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use cli::{BlockArg, Command, LineEditor, LogArg, Output, StorageArg, Which};
use qdisc::Qdisc as _;
use core::fmt::Write as _;
use core::time::Duration;

const PROMPT: &str = "leatos> ";
const POLL_IDLE: Duration = Duration::from_millis(50);
const POLL_ACTIVE: Duration = Duration::from_millis(2);
const ACTIVE_FOR: Duration = Duration::from_secs(2);
/// Bytes read per step (more wait for the next step, which comes at once).
const READ_BATCH: usize = 256;
/// Bytes of long output (`log all`) written per step: about 45 ms at
/// 115200 baud, so the services task and its core's watchdog keep running.
const WRITE_CHUNK: usize = 512;
const CTRL_C: u8 = 0x03;

/// Work for the services task.
pub enum CliAction {
    /// Store this (validated) config and apply it; [`Cli::save_done`] after.
    Save(Box<schema::Config>),
    Reboot,
    /// `storage data create|format [yes]`; [`Cli::storage_done`] after.
    Storage(StorageArg),
    /// `log disk N`: read from the data partition; [`Cli::log_disk_done`].
    LogDisk(usize),
}

/// What the CLI may look at (lent by the services task each step, or by
/// `console_only` on a machine without a NIC: no `sh`, no `services`).
pub struct Ctx<'a> {
    pub hosts: &'a [HostIf],
    pub sh: Option<&'a Shared>,
    pub services: Option<&'a LanServices>,
}

/// Edits not saved yet.
struct Pending {
    config: schema::Config,
    /// The stored config they were made on. Another one by the time of the
    /// save (the web page's) would be undone by it: refused.
    base: Arc<schema::Config>,
}

impl Pending {
    fn outdated(&self) -> bool {
        *config::base() != *self.base
    }
}

pub struct Cli {
    ed: LineEditor,
    pending: Option<Pending>,
    /// Finished lines not run yet (one at a time; held while a save runs).
    queued: VecDeque<String>,
    busy: bool,
    has_store: bool,
    next_poll: timer::Instant,
    active_until: timer::Instant,
    started: bool,
    /// The prompt is on the current line (it prefixes the echoed line).
    prompted: bool,
    /// Long output still being written (text, bytes written).
    stream: Option<(String, usize)>,
    /// Typed while it was: read after it.
    ahead: VecDeque<u8>,
    wan: String,
}

fn after(d: Duration) -> timer::Instant {
    timer::Instant::now().checked_add(d).expect("deadline overflow")
}

impl Cli {
    pub fn new(has_store: bool) -> Self {
        Cli {
            ed: LineEditor::with_secrets(schema::may_hold_secret),
            pending: None,
            queued: VecDeque::new(),
            busy: false,
            has_store,
            next_poll: timer::Instant::now(),
            active_until: timer::Instant::now(),
            started: false,
            prompted: false,
            stream: None,
            ahead: VecDeque::new(),
            wan: String::from("no lease"),
        }
    }

    /// The WAN lease changed (for `status`).
    pub fn set_wan(&mut self, text: String) {
        self.wan = text;
    }

    /// When [`Self::step`] wants to run next (input wakes the task too:
    /// `console::rx_event`).
    pub fn wake_at(&self) -> timer::Instant {
        self.next_poll
    }

    /// More to do right away (output to write, input to read): the
    /// services task yields and steps again.
    pub fn more(&self) -> bool {
        !self.busy && (self.stream.is_some() || !self.queued.is_empty() || !self.ahead.is_empty() || console::rx_pending())
    }

    fn prompt(&mut self) {
        self.prompted = true;
        console::prompt(PROMPT);
    }

    /// Read what was typed and run it. At most one action per step.
    pub fn step(&mut self, ctx: &Ctx) -> Option<CliAction> {
        if !self.started {
            self.started = true;
            println!("  cli             : serial console ready (type help)");
            let to_ram = !config::log_to_console();
            if to_ram {
                println!(
                    "  log             : further messages go to the RAM log (CLI: log; boot argument log=console keeps them here)"
                );
            }
            console::boot_done(to_ram);
            self.prompt();
        }
        let now = timer::Instant::now();
        if now >= self.next_poll {
            // The fallback (no RX interrupt) and a safety net.
            if console::poll_rx() > 0 {
                self.active_until = after(ACTIVE_FOR);
            }
            self.next_poll = after(if now < self.active_until {
                POLL_ACTIVE
            } else {
                POLL_IDLE
            });
        }
        console::cli_output(|| self.work(ctx))
    }

    fn work(&mut self, ctx: &Ctx) -> Option<CliAction> {
        if self.write_stream() {
            return None;
        }
        let mut budget = READ_BATCH;
        while !self.busy {
            if let Some(line) = self.queued.pop_front() {
                let action = self.run(&line, ctx);
                if action.is_some() {
                    return action;
                }
                if self.stream.is_some() {
                    return None; // the prompt follows the output
                }
                self.prompt();
                continue;
            }
            if budget == 0 {
                break;
            }
            let Some(b) = self.ahead.pop_front().or_else(console::read_byte) else { break };
            budget -= 1;
            for out in self.ed.feed(&[b]) {
                match out {
                    Output::Echo(e) => {
                        let mut now = String::from(if self.prompted { PROMPT } else { "" });
                        now.push_str(self.ed.current());
                        console::echo(core::str::from_utf8(&e).unwrap_or(""), &now);
                    }
                    Output::Line(l) => {
                        self.prompted = false;
                        self.queued.push_back(l);
                    }
                    Output::Cancel => self.prompt(),
                }
            }
        }
        None
    }

    /// Ctrl-C while long output is being written: the rest of it goes, and
    /// what was typed before the key.
    fn stopped(&mut self) -> bool {
        while self.ahead.len() < cli::MAX_LINE
            && let Some(b) = console::read_byte()
        {
            self.ahead.push_back(b);
        }
        let Some(at) = self.ahead.iter().rposition(|&b| b == CTRL_C) else {
            return false;
        };
        self.ahead.drain(..=at);
        self.queued.clear();
        self.stream = None;
        println!("^C");
        self.prompt();
        true
    }

    /// Write the next chunk of long output; true while some is left.
    fn write_stream(&mut self) -> bool {
        if self.stream.is_some() && self.stopped() {
            return true;
        }
        let Some((text, done)) = self.stream.as_mut() else {
            return false;
        };
        let mut end = (*done + WRITE_CHUNK).min(text.len());
        while !text.is_char_boundary(end) {
            end += 1;
        }
        print!("{}", &text[*done..end]);
        *done = end;
        if end < text.len() {
            return true;
        }
        self.stream = None;
        self.prompt();
        true
    }

    /// The services task finished a [`CliAction::Storage`]: its output.
    pub fn storage_done(&mut self, text: String) {
        self.busy = false;
        console::cli_output(|| {
            println!("{text}");
            self.prompt();
        });
    }

    /// The services task read the saved log ([`CliAction::LogDisk`]):
    /// shown like `log all` (streamed).
    pub fn log_disk_done(&mut self, text: String) {
        self.busy = false;
        self.stream = Some((text, 0));
    }

    /// The services task finished a [`CliAction::Save`].
    pub fn save_done(&mut self, result: Result<String, String>, rebooting: bool) {
        self.busy = false;
        console::cli_output(|| {
            match result {
                Ok(detail) if rebooting => {
                    self.pending = None;
                    println!("saved ({detail}); the LAN or management settings changed: rebooting");
                }
                Ok(detail) => {
                    self.pending = None;
                    println!("saved and applied ({detail})");
                }
                Err(e) => println!("error: not saved: {e}"),
            }
            if !rebooting {
                self.prompt();
            }
        });
    }

    fn log(&mut self, arg: LogArg) {
        let lines = match arg {
            LogArg::Clear => {
                console::log_clear();
                println!("log cleared");
                return;
            }
            LogArg::Boot => {
                self.stream = Some((boot_log_text(), 0));
                return;
            }
            LogArg::Prev => {
                self.stream = Some((prev_log_text(), 0));
                return;
            }
            LogArg::All => None,
            LogArg::Last(n) => Some(n),
            LogArg::Disk(_) | LogArg::Mark(_) => return,
        };
        let (text, dropped) = console::log_tail(lines, usize::MAX);
        if text.is_empty() {
            println!("log is empty");
            return;
        }
        let mut out = String::new();
        if dropped > 0 && lines.is_none() {
            let _ = writeln!(out, "({dropped} older lines dropped: the RAM log keeps 64 KiB)");
        }
        out.push_str(&text);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        self.stream = Some((out, 0));
    }

    fn run(&mut self, line: &str, ctx: &Ctx) -> Option<CliAction> {
        let cmd = match cli::parse(line) {
            Ok(Some(c)) => c,
            Ok(None) => return None,
            Err(e) => {
                println!("error: {e}");
                return None;
            }
        };
        match cmd {
            Command::Help => println!("{}", cli::HELP),
            Command::Status => status(ctx, &self.wan),
            Command::Leases => self.stream = Some((leases(ctx), 0)),
            Command::Routes => routes(ctx),
            Command::Disk => crate::println!("{}", crate::disk_health::cli_text().trim_end()),
            Command::Storage(StorageArg::Status) => println!("{}", crate::datapart::cli_text()),
            Command::Storage(_) if !self.has_store => println!("error: no store"),
            Command::Storage(arg) => {
                self.busy = true;
                return Some(CliAction::Storage(arg));
            }
            Command::Log(LogArg::Disk(_)) if !self.has_store => println!("error: no store"),
            Command::Log(LogArg::Disk(n)) => {
                self.busy = true;
                return Some(CliAction::LogDisk(n));
            }
            Command::Log(LogArg::Mark(text)) => {
                // Into the log (not CLI output), so on disk too.
                console::cli_output_off(|| println!("  mark            : {text}"));
                println!("marked");
            }
            Command::Log(arg) => self.log(arg),
            Command::Show(w) => {
                let c = match w {
                    Which::Running => Some(config::get().as_ref().clone()),
                    Which::Stored => Some(config::base().as_ref().clone()),
                    Which::Pending => self.pending.as_ref().map(|p| p.config.clone()),
                };
                match c {
                    Some(c) => {
                        let what = match w {
                            Which::Running => "running: stored + boot arguments",
                            Which::Stored => &*alloc::format!("stored: {}", config::source()),
                            Which::Pending => "pending edit (config save to apply)",
                        };
                        // Secrets stay off the console (and its logs).
                        let text = alloc::format!("# {what}\n{}", c.without_secrets().to_toml());
                        self.stream = Some((text, 0));
                    }
                    None => println!("no pending edit"),
                }
            }
            Command::Set(a) => self.edit(|c| c.with_assignment(&a)),
            Command::Unset(p) => self.edit(|c| c.without(&p)),
            Command::Diff => match &self.pending {
                None => println!("no pending edit"),
                Some(p) => {
                    let mut out = String::new();
                    if p.outdated() {
                        let _ = writeln!(out, "# {OUTDATED}");
                    }
                    let d = schema::diff_lines(&p.base, &p.config);
                    if d.is_empty() {
                        out.push_str("no changes\n");
                    }
                    for l in d {
                        // `+ path = value`: secrets' values stay off the console.
                        let path = l[2..].split(" = ").next().unwrap_or("");
                        if schema::is_secret_path(path) {
                            let _ = writeln!(out, "{} {path} = (secret)", &l[..1]);
                        } else {
                            let _ = writeln!(out, "{l}");
                        }
                    }
                    self.stream = Some((out, 0));
                }
            },
            Command::Discard => {
                println!(
                    "{}",
                    if self.pending.take().is_some() {
                        "pending edit dropped"
                    } else {
                        "no pending edit"
                    }
                );
            }
            Command::Save => return self.save(),
            Command::Reboot => {
                println!("rebooting");
                return Some(CliAction::Reboot);
            }
            Command::RebootDefault => {
                if crate::drivers::rpi_firmware::boot_default() {
                    println!("rebooting into the firmware's default (not tryboot's)");
                } else {
                    println!("rebooting");
                }
                return Some(CliAction::Reboot);
            }
            Command::DnsBlock(arg) => dns_block(ctx, arg),
        }
        None
    }

    fn edit(&mut self, f: impl FnOnce(&schema::Config) -> Result<schema::Config, schema::Error>) {
        let (base, r) = match &self.pending {
            Some(p) => (p.base.clone(), f(&p.config)),
            None => {
                let base = config::base();
                let r = f(&base);
                (base, r)
            }
        };
        match r {
            Ok(config) => {
                let n = schema::diff_lines(&base, &config).len();
                self.pending = Some(Pending { config, base });
                println!("pending: {n} changed line(s) against the stored config (config diff, config save)");
            }
            Err(e) => println!("error: {e}"),
        }
    }

    fn save(&mut self) -> Option<CliAction> {
        let Some(p) = &self.pending else {
            println!("no pending edit");
            return None;
        };
        if p.outdated() {
            println!("error: not saved: {OUTDATED}");
            return None;
        }
        let p = &p.config;
        if let Err(issues) = p.validate().and_then(|()| {
            config::savable(p).map_err(|e| match e {
                schema::Error::Invalid(v) => v,
                _ => alloc::vec::Vec::new(),
            })
        }) {
            println!("error: not saved:");
            for i in issues {
                println!("  {i}");
            }
            return None;
        }
        if !self.has_store {
            println!("error: no store: changes cannot be saved");
            return None;
        }
        if schema::diff_lines(&config::base(), p).is_empty() {
            println!("no changes");
            self.pending = None;
            return None;
        }
        self.busy = true;
        Some(CliAction::Save(Box::new(p.clone())))
    }
}

const OUTDATED: &str = "the stored config changed since this edit began (the web page?), and saving would undo that: \
    config discard, then edit again";

fn dur(s: u64) -> String {
    let (d, h, m) = (s / 86400, s % 86400 / 3600, s % 3600 / 60);
    let mut out = String::new();
    if d > 0 {
        let _ = write!(out, "{d}d ");
    }
    let _ = write!(out, "{h}h {m}m {}s", s % 60);
    out
}

fn status(ctx: &Ctx, wan: &str) {
    println!(
        "LeatOS {} ({}), up {}",
        env!("CARGO_PKG_VERSION"),
        if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" },
        dur(timer::uptime().as_secs())
    );
    println!("config   : {}", config::source());
    println!("cmdline  : {}", config::Redacted(config::bootargs()));
    println!(
        "console  : rx {}, {} byte(s) lost, log {}",
        if console::rx_irq() { "interrupt" } else { "polled" },
        console::rx_dropped(),
        if console::logging_to_ram() { "in RAM (log)" } else { "on the console and in RAM (log)" }
    );
    match console::boot_took_ms() {
        Some(ms) => println!("boot     : {}.{:03} s to the CLI (log boot)", ms / 1000, ms % 1000),
        None => println!("boot     : not over"),
    }
    println!("previous : {} (log prev)", crate::pstore::summary());
    println!("wan      : {wan}");
    if ctx.sh.is_none() {
        println!("ports    : none (no NIC found: no network, only this console)");
    }
    let (ports, links) = ctx.sh.map_or((&[][..], &[][..]), |s| (&s.ports[..], &s.links[..]));
    for (pi, p) in ports.iter().enumerate() {
        let snap = *p.snap.lock();
        let (q, rate) = {
            let q = p.qdisc.lock();
            (q.stats(), q.rate())
        };
        let link = match snap.link {
            Some((true, mbps, full)) => alloc::format!("up {mbps} Mbit/s{}", if full { "" } else { " half" }),
            Some((false, ..)) => String::from("down"),
            None => String::from("link -"),
        };
        // Every link on the port: the WAN, or the networks on lan0.
        let addrs: Vec<String> = ctx
            .hosts
            .iter()
            .zip(links)
            .filter(|(_, l)| l.port() == Some(pi))
            .flat_map(|(h, l)| {
                h.addrs_text()
                    .into_iter()
                    .map(|a| match l.vid() {
                        0 => a,
                        v => alloc::format!("{a} (vlan {v})"),
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        println!(
            "{:<9}: {} {link}, {}, rx {} / tx {} pkts, {}, qdisc sent {} drops {} ecn {} backlog {}",
            p.name,
            p.model,
            if addrs.is_empty() { String::from("no address") } else { addrs.join(" ") },
            snap.stats.rx_packets,
            snap.stats.tx_packets,
            rate.map(|r| alloc::format!("shaped {} kbit/s", r.bits_per_sec / 1000))
                .unwrap_or_else(|| String::from("unshaped")),
            q.dequeued,
            q.dropped,
            q.marked,
            q.backlog_packets
        );
    }
    if config::qos().ingress
        && let Some(sh) = ctx.sh
    {
        let (q, rate) = {
            let q = sh.ingress.lock();
            (q.stats(), q.rate())
        };
        println!(
            "ingress  : download {}, qdisc sent {} drops {} ecn {} backlog {}",
            rate.map(|r| alloc::format!("shaped {} kbit/s", r.bits_per_sec / 1000))
                .unwrap_or_else(|| String::from("unshaped")),
            q.dequeued,
            q.dropped,
            q.marked,
            q.backlog_packets
        );
    }
    for l in crate::net::wg::status_lines() {
        println!("{l}");
    }
    if let Some(w) = crate::net::wan6::state() {
        println!(
            "wan ipv6 : prefix {} (DHCPv6-PD {}), address {}, router {}",
            w.prefix.map_or(String::from("none"), |(p, l)| alloc::format!("{p}/{l}")),
            w.pd_state,
            w.prefix.and_then(|(p, l)| config::wan_address6(p, l)).map_or(String::from("none"), |a| alloc::format!("{a}")),
            match w.gateway {
                Some(g) => alloc::format!("{g} ({})", if w.from_ra { "RA" } else { "PPPoE peer, no RA" }),
                None => String::from("none"),
            }
        );
    }
    for (name, m) in ctx.services.map(LanServices::mdns_status).unwrap_or_default() {
        println!(
            "mdns     : {name}: {} in, {} out, {} filtered, {} dup, {} rate-limited, {} bad, {} foreign, {} foreign addresses",
            m.received, m.sent, m.filtered, m.duplicate, m.rate_limited, m.malformed, m.foreign, m.foreign_addresses
        );
    }
    if let Some(p) = ctx.services.and_then(LanServices::mdns_proxy_status) {
        println!(
            "mdns dns : {} queries ({} answered, {} empty, {} waited), {} asked, {} records, {} purged, {} foreign, {} rate-limited",
            p.queries, p.answered, p.no_data, p.held, p.mdns_queries, p.records, p.purged, p.foreign_addresses, p.rate_limited
        );
    }
    if let Some(svc) = ctx.services {
        let ups: Vec<String> = svc.upstreams().iter().map(|a| alloc::format!("{a}")).collect();
        println!(
            "dns      : {} ({})",
            if ups.is_empty() { String::from("no upstreams") } else { ups.join(", ") },
            svc.upstream_source()
        );
        let (st, fill) = svc.dns_stats();
        println!(
            "dns      : {} queries: {} local ({} hidden, {} special-use), {} cache hits, {} forwarded, {} merged, {} timeouts ({} failures from the cache); {} cached; prefetch {} sent, {} failed; {} stale",
            st.queries,
            st.local_answers,
            st.hidden,
            st.special,
            st.cache_hits,
            st.forwarded,
            st.merged,
            st.timeouts,
            st.cached_failures,
            fill.total(),
            st.prefetches,
            st.prefetch_failed,
            st.stale_answers
        );
        println!(
            "dns-cache: {} / {} entries: {} live, {} stale, {} expired; {} KiB; {} evicted ({} live)",
            fill.total(),
            fill.limit,
            fill.live,
            fill.stale,
            fill.expired,
            fill.bytes.div_ceil(1024),
            fill.evicted,
            fill.evicted_live
        );
        let (accepted, open, evicted) = svc.dns_tcp_status();
        println!(
            "dns-tcp  : {} queries, {} connections ({} open, {} cut to free a slot)",
            st.tcp_queries, accepted, open, evicted
        );
        let u = svc.up_tcp_counters();
        println!(
            "dns-tcp  : upstream: {} truncated answers asked again, {} whole, {} truncated given ({} connections, {} failed, {} not tried)",
            st.tcp_retries, st.tcp_answers, st.tcp_fallbacks, u.queries, u.failures, u.busy
        );
        let (servers, switches) = svc.dns_servers();
        println!(
            "dns-up   : {} asked a second server (slow), {} the next (failed); {} copies to compare, {switches} changes",
            st.hedged, st.failovers, st.copies
        );
        for u in servers {
            println!(
                "dns-up   : {}{}: {}, {} asked, {} answered, down {} time(s)",
                u.ip,
                if u.preferred { " (preferred)" } else { "" },
                match (u.down_ms, u.rtt_ms) {
                    (Some(ms), _) => alloc::format!("down, tried again in {} s", ms.div_ceil(1000)),
                    (None, Some(ms)) => alloc::format!("{ms} ms"),
                    (None, None) => String::from("not timed yet"),
                },
                u.asked,
                u.answered,
                u.failures
            );
        }
        for l in svc.dot_status_lines() {
            println!("dns-tls  : {l}");
        }
    }
    let ntp = ctx.services.and_then(LanServices::ntp_status);
    match (wallclock::now(), &ntp) {
        (Some(t), Some(n)) if n.synced.is_some() => {
            let s = n.synced.unwrap();
            println!(
                "time     : {t} (ntp {}, stratum {}, delay {} ms, counter {} ppm)",
                n.server.map(|a| alloc::format!("{a}")).unwrap_or_default(),
                s.stratum,
                s.delay / 1_000_000,
                wallclock::fmt_ppb(n.freq_ppb)
            );
        }
        (Some(t), _) => println!("time     : {t}"),
        (None, Some(n)) if n.servers.is_empty() => println!("time     : unknown (no NTP servers)"),
        (None, Some(n)) => println!("time     : not synced (ntp {})", n.servers.join(", ")),
        (None, None) => println!("time     : unknown"),
    }
    match crate::watchdog::status() {
        Some(w) if !w.enabled => println!("watchdog : off (watchdog=0)"),
        Some(w) => println!(
            "watchdog : {} + cross-core check{}",
            w.hw.map(|h| alloc::format!("{h} {} s", w.hw_secs))
                .unwrap_or_else(|| String::from("software only")),
            if w.fired_last_boot { "; last reset by the watchdog" } else { "" }
        ),
        None => println!("watchdog : -"),
    }
    let mut cpu = String::new();
    for core in 0..crate::smp::online() {
        let mut last = None;
        crate::cpuload::history(core, 0, u64::MAX, |x| last = Some(x));
        if let Some(x) = last {
            let _ = write!(cpu, "{}core {core} {}.{}%", if core > 0 { ", " } else { "" }, x.busy / 10, x.busy % 10);
            if let Some(m) = crate::cpuclock::read(core) {
                let _ = write!(cpu, " at {m} MHz");
            }
        }
    }
    println!("cpu      : {} (last second)", if cpu.is_empty() { "-" } else { &cpu });
    {
        use crate::drivers::cputemp;
        match cputemp::read() {
            Some(t) => println!(
                "temp     : {}{}",
                cputemp::fmt_mc(t),
                cputemp::htc().map(|h| alloc::format!(" (throttles at {})", cputemp::fmt_mc(h))).unwrap_or_default()
            ),
            None => println!("temp     : - (no sensor)"),
        }
    }
    if let Some(fan) = crate::fan::status() {
        println!("fan      : {fan}");
    }
    let (used, free) = crate::mm::heap::usage();
    println!(
        "memory   : heap {} KiB used, {} MiB free; forwarded {}, connections {} ({} early-dropped)",
        used >> 10,
        free >> 20,
        crate::net::datapath::FORWARDED.load(core::sync::atomic::Ordering::Relaxed),
        ctx.sh.map_or(0, Shared::conntrack),
        crate::net::datapath::EARLY_DROPS.load(core::sync::atomic::Ordering::Relaxed)
    );
}

/// `dns block [status|update|test]` (docs/dns-blocklists.md §6).
fn dns_block(ctx: &Ctx, arg: BlockArg) {
    let Some(svc) = ctx.services else {
        println!("no LAN services");
        return;
    };
    let lists = svc.blocklists();
    match arg {
        BlockArg::Update if lists.sources.is_empty() => println!("no [[dns.blocklist]] to fetch"),
        BlockArg::Update => {
            crate::net::blocklist::request_update();
            println!("fetching {} list(s); dns block shows how it goes", lists.sources.len());
        }
        BlockArg::Test { name, network } => match svc.block_test(&name, network.as_deref()) {
            Ok((net, v, cname)) => println!("{}", lists.verdict_text(&name, &net, v, cname.as_deref())),
            Err(e) => println!("{e}"),
        },
        BlockArg::Status => {
            let (set, hits, views) = svc.dns_block();
            let (st, _) = svc.dns_stats();
            let Some(set) = set else {
                if lists.sources.is_empty() {
                    println!("dns block: off (no [dns.block] names, no [[dns.blocklist]])");
                    return;
                }
                println!("dns block: nothing loaded yet");
                return dns_block_lists(lists, hits);
            };
            println!(
                "dns block: {} name(s) blocked, {} allowed, {} KiB; {} queries blocked ({} by a CNAME), {} allowed through",
                set.blocked_len(),
                set.allowed_len(),
                set.bytes() / 1024,
                st.blocked,
                st.blocked_cname,
                st.block_allowed
            );
            let mut line = String::new();
            if let Some((took, steps)) = lists.last_build {
                let _ = write!(line, "last build {} ms in {steps} step(s), ", took.as_millis());
            }
            let _ = write!(
                line,
                "longest step {} us (download {} us, build {} us)",
                lists.longest_step.as_micros(),
                lists.longest_fetch.as_micros(),
                lists.longest_build.as_micros()
            );
            println!("  {line}");
            if let Some(n) = &lists.stored {
                println!("  {n}");
            }
            dns_block_lists(lists, hits);
            let cfg = config::get();
            let names = cfg
                .networks
                .iter()
                .map(|n| n.name.as_str())
                .enumerate()
                .chain(core::iter::once((schema::WG_VIEW, schema::WG_VIEW_NAME)));
            // The tunnel: its bit and its peers' zones' after it.
            let count = |bit: usize| if bit == schema::WG_VIEW { views[bit..31].iter().sum() } else { views[bit] };
            let mut by = String::new();
            for (bit, name) in names {
                let n: u64 = count(bit);
                if n > 0 {
                    let _ = write!(by, " {name} {n}");
                }
            }
            if !by.is_empty() {
                println!("  blocked by network:{by}");
            }
        }
    }
}

/// One line per source: the config's own names, then each list.
fn dns_block_lists(lists: &crate::net::blocklist::Blocklists, hits: &[u64]) {
    use crate::net::blocklist::Phase;
    println!("  {:<4}dns.block: {} hit(s)", 0, hits.first().copied().unwrap_or(0));
    let now = timer::Instant::now();
    for (i, l) in lists.sources.iter().enumerate() {
        let st = l.list().map(|l| l.stats).unwrap_or_default();
        let state = match &l.phase {
            Phase::Waiting => String::from("waiting"),
            Phase::Fetching => String::from("fetching"),
            Phase::Loaded => String::from("loaded"),
            Phase::NotModified => String::from("not modified"),
            Phase::Failed(e) => alloc::format!("failed: {e}"),
            Phase::Stored => String::from("saved copy (not fetched since boot)"),
        };
        println!("  {:<4}{}", i + 1, l.url);
        let mut line = alloc::format!("{state}; {} name(s), {} allowed, {} ignored", st.blocked, st.allowed, st.ignored);
        if let Some(t) = l.last_ok {
            let _ = write!(line, "; ok {} ago", dur(now.saturating_duration_since(t).as_secs()));
        }
        if let Some(t) = l.next_at() {
            let _ = write!(line, "; next in {}", dur(t.saturating_duration_since(now).as_secs()));
        }
        let _ = write!(line, "; {} hit(s)", hits.get(i + 1).copied().unwrap_or(0));
        println!("      {line}");
    }
}

fn routes(ctx: &Ctx) {
    let Some(sh) = ctx.sh else {
        println!("no network (no NIC found)");
        return;
    };
    for r in sh.route_rows() {
        let dst = alloc::format!("{}/{}", r.dst.0, r.dst.1);
        let via = r.via.map_or_else(|| String::from("-"), |v| alloc::format!("{v}"));
        println!(
            "{dst:<18} via {via:<15} dev {:<8} {}{}{}",
            r.dev,
            r.kind,
            r.name.map(|n| alloc::format!(" {n}")).unwrap_or_default(),
            match (r.active, r.dst.0.is_ipv6()) {
                (true, _) => "",
                (false, false) => " (inactive: no network holds its router)",
                (false, true) => " (inactive: its router is in no network's unique local /64)",
            }
        );
    }
}

fn leases(ctx: &Ctx) -> String {
    let (Some(svc), Some(sh)) = (ctx.services, ctx.sh) else {
        return String::from("no LAN services\n");
    };
    let mut out = String::new();
    let now = timer::uptime().as_secs();
    for (_, l, v6) in svc.leases_with_ipv6(sh, timer::uptime().as_millis() as u64) {
        let _ = writeln!(
            out,
            "{:<15} {}  {:<20} {} {}{}",
            l.ip,
            schema::Mac(l.mac),
            l.hostname.as_deref().unwrap_or("-"),
            if l.state == proto_dhcp::v4::server::LeaseState::Bound { "bound, expires in" } else { "offered, expires in" },
            if l.restored { "at most " } else { "" },
            dur(l.expires.saturating_sub(now))
        );
        // The IPv6 addresses its MAC was seen at (neighbor discovery).
        for a in v6 {
            let _ = writeln!(out, "  {a}");
        }
    }
    if out.is_empty() {
        out.push_str("no leases\n");
    }
    out
}

/// `log boot`: the boot log with a header (and its footer when lines did
/// not fit).
fn boot_log_text() -> String {
    let b = console::boot_log();
    if b.off {
        return String::from("boot log off (boot argument bootlog=0)\n");
    }
    let mut out = String::new();
    match b.took_ms {
        Some(ms) => {
            let _ = writeln!(out, "(boot log: {}.{:03} s to the CLI)", ms / 1000, ms % 1000);
        }
        None => out.push_str("(boot log: boot not over)\n"),
    }
    out.push_str(&b.text);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if b.dropped_lines > 0 {
        let _ = writeln!(out, "({} more lines not kept: the boot log keeps 32 KiB)", b.dropped_lines);
    }
    out
}

/// `log prev`: the previous boot's log, with a header.
fn prev_log_text() -> String {
    let mut out = alloc::format!("(previous boot: {})\n", crate::pstore::summary());
    if let crate::pstore::Found::Prev(p) = crate::pstore::previous() {
        if let Some(f) = &p.fatal {
            let _ = writeln!(out, "(its fatal report: {f})");
        }
        out.push_str(&p.text);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// The CLI on a machine without a NIC, where no `svc` runs (a board
/// before its network driver, docs/raspberry-pi.md): `status`, `log`,
/// `disk`, `config show / set / diff`, `reboot`. Nothing to save to here:
/// the store is `svc`'s, so `config save` and `storage` say "no store".
pub async fn console_only() {
    let mut cli = Cli::new(false);
    let rx = console::rx_event();
    let events: Vec<&'static crate::irq::IrqEvent> = rx.into_iter().collect();
    loop {
        if let Some(rx) = rx {
            rx.take();
        }
        let ctx = Ctx { hosts: &[], sh: None, services: None };
        if let Some(CliAction::Reboot) = cli.step(&ctx) {
            crate::watchdog::stop();
            crate::drivers::rpi_firmware::before_reset();
            crate::pstore::end(crate::pstore::End::Reboot);
            crate::arch::power::reset();
        }
        if cli.more() {
            crate::executor::yield_now().await;
            continue;
        }
        let delay = cli.wake_at().saturating_duration_since(timer::Instant::now());
        crate::net::stack::WaitAny::new(&events, timer::sleep(delay)).await;
    }
}
