//! One HTTPS download at a time, in the services task: for the DNS
//! blocklists (`blocklist.rs`) and the list of UniFi firmware
//! (`unifi_firmware.rs`), each with an [`Https`] of its own.
//!
//! The host name goes through the router's own resolver ([`Https::lookups`],
//! [`Https::dns_answer`]; the owner is the "client"), then TCP from the WAN
//! on a random router-local port (61000–64999, open in
//! `shared::TCP_CLIENT_PORTS` while it lasts), TLS with DoT's rules
//! (`proto_dot::Stream`: Mozilla's roots and `dns.tls_ca`, the clock rules
//! before SNTP), HTTP/1.1 (`proto_http::client`: conditional GET, up to
//! [`MAX_REDIRECTS`] HTTPS redirects, a limited body). The owner gets the
//! body as it streams in. An address of the host that does not connect or
//! answer is followed by its next one (`Https::next_address`).
//!
//! [`Https::step`] stops at the time it is given (docs/dns-blocklists.md §5:
//! the executor is cooperative); with more to do, [`Https::busy`].

use crate::net::shared::TCP_CLIENT_PORTS;
use crate::net::svc::HostIf;
use crate::timer;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;
use proto_dns::wire;
use proto_dot::{ServerName, State as TlsState, Stream};
use proto_http::client::{Answer, Event, Head, Response, Url};
use proto_tcp::{Handle as SocketHandle, Socket, State as TcpState};

/// Name lookup.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// The host's addresses tried at most (A, then AAAA), and how long one has
/// to accept the connection while there are others.
const MAX_ADDRESSES: usize = 6;
const TRY_TIMEOUT: Duration = Duration::from_secs(10);
/// TCP connect, TLS handshake and the response head.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// One download, whole.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_REDIRECTS: u8 = 3;
/// A closed socket is removed after this at the latest.
const LINGER: Duration = Duration::from_secs(5);
/// TCP windows: the receive buffer is the window, so it sets the rate.
const RX_BUF: usize = 64 * 1024;
const TX_BUF: usize = 4 * 1024;
const PORT_BASE: u16 = 61_000;
const PORT_SPAN: u16 = 4_000;
/// Bytes read from TCP at a time (then parsed before the next).
const READ: usize = 4096;

/// The TLS settings, or why there are none.
pub type Tls = Result<proto_dot::Config, String>;

/// What to download.
pub struct Get {
    pub url: String,
    /// Validators of the copy at hand.
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// There is one, which a 304 can declare current.
    pub have_copy: bool,
    pub max_body: u64,
}

/// How a download ended.
pub enum End {
    /// The whole body was handed over. `undated`: the certificate's dates
    /// could not be checked against any clock (before SNTP, no usable RTC):
    /// download it again once the time is known.
    Content { etag: Option<String>, last_modified: Option<String>, bytes: u64, undated: bool },
    NotModified,
    Failed(String),
}

enum Step {
    /// Waiting for the resolver (`id`; AAAA after an A without address).
    Resolve { id: u16, v6: bool },
    Transfer(Box<Transfer>),
}

struct Transfer {
    sock: SocketHandle,
    port: u16,
    tls: Stream,
    resp: Response,
    head: Option<Head>,
    error: Option<String>,
    done: bool,
}

struct Fetch {
    get: Get,
    url: Url,
    redirects: u8,
    step: Step,
    started: timer::Instant,
    /// The current step's deadline (resolve, connect + head).
    until: timer::Instant,
    /// To be connected until then, else the next address.
    connect_by: Option<timer::Instant>,
    /// The host's addresses not tried yet.
    others: VecDeque<IpAddr>,
    /// AAAA records were asked for too (or the URL has an address).
    v6_asked: bool,
    tried: usize,
    /// Why the last address did not do.
    last_error: String,
}

impl Fetch {
    fn head_seen(&self) -> bool {
        matches!(&self.step, Step::Transfer(t) if t.head.is_some())
    }
}

pub struct Https {
    fetch: Option<Fetch>,
    /// It failed outside of [`Self::step`], which reports it.
    failed: Option<String>,
    /// Lookups for the resolver to take.
    queries: Vec<Vec<u8>>,
    next_id: u16,
    /// More to do right away (data waiting).
    more: bool,
    closing: Vec<(SocketHandle, u16, timer::Instant)>,
}

pub fn later(from: timer::Instant, d: Duration) -> timer::Instant {
    from.checked_add(d).unwrap_or(from)
}

/// `d` ± 10 %, at random.
pub fn jitter(d: Duration) -> Duration {
    let tenth = d.as_millis() as u64 / 10;
    let off = if tenth == 0 { 0 } else { crate::entropy::u64() % (2 * tenth + 1) };
    Duration::from_millis(d.as_millis() as u64 - tenth + off)
}

fn free_port() -> u16 {
    loop {
        let p = PORT_BASE + (crate::entropy::u64() % u64::from(PORT_SPAN)) as u16;
        if !TCP_CLIENT_PORTS.is_open(p) {
            return p;
        }
    }
}

impl Https {
    pub fn new() -> Https {
        Https { fetch: None, failed: None, queries: Vec::new(), next_id: (crate::entropy::u64() as u16).max(1), more: false, closing: Vec::new() }
    }

    /// Start a download; one still running is given up. [`Self::step`]
    /// tells how it ended, also when it cannot even start.
    pub fn get(&mut self, get: Get, tls: &Tls, wan: &mut HostIf) {
        self.cancel(wan);
        match Url::parse(&get.url) {
            Ok(url) => self.begin(get, url, 0, timer::Instant::now(), tls, wan),
            Err(e) => self.failed = Some(format!("{e}")),
        }
    }

    /// Give up the download, without an [`End`].
    pub fn cancel(&mut self, wan: &mut HostIf) {
        self.failed = None;
        self.queries.clear();
        self.close(true, wan);
    }

    fn drop_socket(&mut self, t: &Transfer, abort: bool, wan: &mut HostIf) {
        let s = wan.tcp.get_mut(t.sock);
        if abort {
            s.abort();
        } else {
            s.close();
        }
        self.closing.push((t.sock, t.port, later(timer::Instant::now(), LINGER)));
    }

    /// Lookups for the resolver (as from the owner, `View::ROUTER`).
    pub fn lookups(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.queries)
    }

    fn lookup(&mut self, host: &str, v6: bool) -> u16 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.queries.push(wire::build_query(id, host, if v6 { wire::TYPE_AAAA } else { wire::TYPE_A }));
        id
    }

    /// The resolver's answer to one of our lookups.
    pub fn dns_answer(&mut self, data: &[u8], tls: &Tls, wan: &mut HostIf) {
        let Ok(h) = wire::Header::parse(data) else { return };
        let Some(f) = self.fetch.as_ref() else { return };
        let Step::Resolve { id, v6 } = f.step else { return };
        if h.id != id {
            return;
        }
        let recs = wire::records(data).unwrap_or_default();
        let addrs: VecDeque<IpAddr> = if v6 {
            wire::answer_ipv6s(data, &recs).into_iter().map(IpAddr::V6).collect()
        } else {
            wire::answer_ipv4s(data, &recs).into_iter().map(IpAddr::V4).collect()
        };
        let found = !addrs.is_empty();
        if let Some(f) = self.fetch.as_mut() {
            f.others = addrs;
            if !found && f.last_error.is_empty() {
                f.last_error = format!("cannot resolve {} (rcode {})", f.url.host, h.rcode());
            }
        }
        self.next_address(tls, wan);
    }

    /// Connect to the next address of the host: the A records in turn, then
    /// the AAAA records; with none left the download failed.
    fn next_address(&mut self, tls: &Tls, wan: &mut HostIf) {
        let Some(f) = self.fetch.as_mut() else { return };
        if f.tried < MAX_ADDRESSES
            && let Some(ip) = f.others.pop_front()
        {
            f.tried += 1;
            return self.connect(ip, tls, wan);
        }
        // A global source address (asked for a documentation address, so
        // the answer stands for any global destination): AAAA is worth
        // asking for.
        let has_v6 = wan.link.source_for(core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()).is_some();
        if f.tried < MAX_ADDRESSES && !f.v6_asked && has_v6 {
            f.v6_asked = true;
            let host = f.url.host.clone();
            let id = self.lookup(&host, true);
            if let Some(f) = self.fetch.as_mut() {
                f.step = Step::Resolve { id, v6: true };
                f.until = later(timer::Instant::now(), RESOLVE_TIMEOUT);
            }
            return;
        }
        let why = core::mem::take(&mut f.last_error);
        let why = if f.tried > 1 { format!("{why} ({} addresses tried)", f.tried) } else { why };
        self.fail(why);
    }

    /// This address does not do (no connection, no answer): the next.
    fn try_next(&mut self, why: String, tls: &Tls, wan: &mut HostIf) {
        let Some(f) = self.fetch.as_mut() else { return };
        f.last_error = why;
        f.connect_by = None;
        if let Step::Transfer(t) = core::mem::replace(&mut f.step, Step::Resolve { id: 0, v6: true }) {
            self.drop_socket(&t, true, wan);
        }
        self.next_address(tls, wan);
    }

    /// Before a connection was made: nothing to close.
    fn fail(&mut self, why: String) {
        self.fetch = None;
        self.failed = Some(why);
    }

    /// Resolve the URL's host, or connect to an address literal.
    fn begin(&mut self, get: Get, url: Url, redirects: u8, started: timer::Instant, tls: &Tls, wan: &mut HostIf) {
        let ip = url.ip();
        let id = if ip.is_none() { self.lookup(&url.host, false) } else { 0 };
        let until = later(timer::Instant::now(), RESOLVE_TIMEOUT);
        self.fetch = Some(Fetch {
            get,
            url,
            redirects,
            step: Step::Resolve { id, v6: false },
            started,
            until,
            connect_by: None,
            others: ip.into_iter().collect(),
            v6_asked: ip.is_some(),
            tried: 0,
            last_error: String::new(),
        });
        if ip.is_some() {
            self.next_address(tls, wan);
        }
    }

    fn connect(&mut self, ip: IpAddr, tls: &Tls, wan: &mut HostIf) {
        let Some(f) = self.fetch.as_mut() else { return };
        let Some(source) = wan.link.source_for(ip) else {
            return self.try_next(format!("no WAN address to reach {ip}"), tls, wan);
        };
        let stream = match tls {
            Ok(cfg) => ServerName::try_from(f.url.host.clone())
                .map_err(|_| String::from("bad server name"))
                .and_then(|n| Stream::new(cfg, n).map_err(|e| format!("{e}"))),
            Err(e) => Err(e.clone()),
        };
        let mut session = match stream {
            Ok(t) => t,
            Err(e) => return self.fail(format!("TLS: {e}")),
        };
        session.send(&proto_http::client::request(&f.url, f.get.etag.as_deref(), f.get.last_modified.as_deref()));
        let port = free_port();
        let mut sock = Socket::new(RX_BUF, TX_BUF);
        sock.set_timeout(Some(CONNECT_TIMEOUT.as_millis() as u64));
        if let Err(e) = sock.connect(SocketAddr::new(source, port), SocketAddr::new(ip, f.url.port)) {
            return self.try_next(format!("connect: {e:?}"), tls, wan);
        }
        TCP_CLIENT_PORTS.open(port);
        let sock = wan.tcp.add(sock);
        let now = timer::Instant::now();
        f.until = later(now, CONNECT_TIMEOUT);
        f.connect_by = (!f.others.is_empty()).then(|| later(now, TRY_TIMEOUT));
        let resp = Response::new(f.get.max_body);
        f.step = Step::Transfer(Box::new(Transfer { sock, port, tls: session, resp, head: None, error: None, done: false }));
    }

    /// Move the download along until `stop`. `on` gets each response's
    /// head (a redirect's too: `Head::answer`) and the body in parts; what
    /// it refuses ends the download.
    pub fn step(&mut self, tls: &Tls, wan: &mut HostIf, stop: timer::Instant, on: impl FnMut(Event<'_>) -> Result<(), String>) -> Option<End> {
        self.more = false;
        let end = self.transfer(tls, wan, stop, on);
        // Sockets on their way out.
        let now = timer::Instant::now();
        self.closing.retain(|&(h, port, until)| {
            let s = wan.tcp.get_mut(h);
            let done = s.state() == TcpState::Closed || now >= until;
            if done {
                s.abort();
                wan.tcp.remove(h);
                TCP_CLIENT_PORTS.close(port);
            }
            !done
        });
        end
    }

    /// Take the download off and close its connection.
    fn close(&mut self, abort: bool, wan: &mut HostIf) -> Option<Fetch> {
        let f = self.fetch.take()?;
        if let Step::Transfer(t) = &f.step {
            self.drop_socket(t, abort, wan);
        }
        Some(f)
    }

    fn transfer(&mut self, tls: &Tls, wan: &mut HostIf, stop: timer::Instant, mut on: impl FnMut(Event<'_>) -> Result<(), String>) -> Option<End> {
        if let Some(why) = self.failed.take() {
            return Some(End::Failed(why));
        }
        let now = timer::Instant::now();
        let f = self.fetch.as_mut()?;
        if now.saturating_duration_since(f.started) > DOWNLOAD_TIMEOUT {
            self.close(true, wan);
            return Some(End::Failed(format!("not done after {} s", DOWNLOAD_TIMEOUT.as_secs())));
        }
        if let Step::Transfer(t) = &f.step
            && f.connect_by.is_some()
            && !matches!(wan.tcp.get_mut(t.sock).state(), TcpState::SynSent | TcpState::SynReceived)
        {
            f.connect_by = None; // connected (or refused, seen below)
        }
        if now >= f.until && !f.head_seen() || f.connect_by.is_some_and(|t| now >= t) {
            if let Step::Resolve { .. } = f.step {
                let why = if f.last_error.is_empty() { format!("no answer resolving {}", f.url.host) } else { core::mem::take(&mut f.last_error) };
                self.close(true, wan);
                return Some(End::Failed(why));
            }
            self.try_next(String::from("no answer (TCP, TLS or HTTP timed out)"), tls, wan);
            return self.failed.take().map(End::Failed);
        }
        let have_copy = f.get.have_copy;
        let Step::Transfer(t) = &mut f.step else { return None };
        let s = wan.tcp.get_mut(t.sock);
        let mut buf = [0u8; READ];
        loop {
            // TLS bytes out (the request, handshake, alerts).
            while !t.tls.outgoing().is_empty() && s.can_send() {
                match s.send_slice(t.tls.outgoing()) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => t.tls.consume(n),
                }
            }
            if t.done || t.error.is_some() || !s.can_recv() {
                break;
            }
            if timer::Instant::now() >= stop {
                self.more = true;
                break;
            }
            match s.recv_slice(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => t.tls.receive(&buf[..n]),
            }
            let plain = t.tls.take_plain();
            let Transfer { resp, head, error, done, .. } = &mut **t;
            let r = resp.feed(&plain, |e| {
                match &e {
                    Event::Head(h) => *head = Some(h.clone()),
                    Event::Body(_) => {}
                    Event::Done => *done = true,
                }
                if error.is_none() {
                    *error = on(e).err();
                }
            });
            if let Err(e) = r {
                t.error = Some(format!("HTTP: {e}"));
            }
        }
        let gone = matches!(
            s.state(),
            TcpState::Closed | TcpState::CloseWait | TcpState::TimeWait | TcpState::Closing | TcpState::LastAck
        );
        // The end of the stream: the server's close_notify (the TCP close
        // may wait for ours: stunnel does), or TCP closed after all was
        // read. A body that runs until the close counts only with the
        // close_notify.
        if (gone || t.tls.peer_closed()) && !t.done && t.error.is_none() && !s.can_recv() {
            let clean = t.tls.peer_closed();
            if !clean {
                t.tls.tcp_closed();
            }
            let Transfer { resp, done, .. } = &mut **t;
            match resp.close(clean, |e| {
                if e == Event::Done {
                    *done = true;
                }
            }) {
                Ok(()) => {}
                Err(_) if t.head.is_none() && matches!(t.tls.state(), TlsState::Handshaking | TlsState::Failed(_) | TlsState::Closed) => {
                    t.error = Some(match t.tls.state() {
                        TlsState::Failed(e) => format!("TLS: {e}"),
                        _ => String::from("connection refused or closed before an answer"),
                    });
                }
                Err(e) => t.error = Some(format!("HTTP: {e}")),
            }
        }
        if let TlsState::Failed(e) = t.tls.state()
            && t.error.is_none()
            && !t.done
        {
            t.error = Some(format!("TLS: {e}"));
        }
        if let Some(e) = t.error.take() {
            // Before an answer: another address may do better.
            if t.head.is_none() && !e.starts_with("HTTP:") {
                self.try_next(e, tls, wan);
                return self.failed.take().map(End::Failed);
            }
            self.close(true, wan);
            return Some(End::Failed(e));
        }
        if !t.done {
            return None;
        }
        t.tls.close();
        while !t.tls.outgoing().is_empty() && s.can_send() {
            match s.send_slice(t.tls.outgoing()) {
                Ok(0) | Err(_) => break,
                Ok(n) => t.tls.consume(n),
            }
        }
        let head = t.head.take().expect("a response ends after its head");
        let bytes = t.resp.body_len();
        // Checked at the RTC's time is good enough.
        let undated = t.tls.opened_without_time() && t.tls.dates() != Some(proto_dot::Dates::Rtc);
        let answer = head.answer(have_copy);
        let f = self.close(matches!(answer, Answer::Failed(_)), wan)?;
        Some(match answer {
            Answer::Content => {
                End::Content { etag: head.header("etag").map(String::from), last_modified: head.header("last-modified").map(String::from), bytes, undated }
            }
            Answer::NotModified => End::NotModified,
            Answer::Failed(why) => End::Failed(why),
            Answer::Redirect(to) => match f.url.join(&to) {
                Ok(_) if f.redirects >= MAX_REDIRECTS => End::Failed(format!("more than {MAX_REDIRECTS} redirects")),
                Ok(next) => {
                    self.begin(f.get, next, f.redirects + 1, f.started, tls, wan);
                    return None;
                }
                Err(e) => End::Failed(format!("redirect to {to}: {e}")),
            },
        })
    }

    /// Work waiting that should not wait for a packet or a timer.
    pub fn busy(&self) -> bool {
        self.more || self.failed.is_some() || !self.queries.is_empty()
    }

    /// When [`Self::step`] must run again.
    pub fn next_deadline(&self) -> Option<timer::Instant> {
        let fetch = self.fetch.as_ref().map(|f| {
            let whole = later(f.started, DOWNLOAD_TIMEOUT);
            let step = if f.head_seen() { whole } else { f.until.min(whole) };
            f.connect_by.map_or(step, |t| step.min(t))
        });
        fetch.into_iter().chain(self.closing.iter().map(|c| c.2)).min()
    }
}
