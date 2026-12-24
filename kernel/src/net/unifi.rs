//! UniFi devices (docs/unifi-devices.md): the router's side of finding
//! them. With `[unifi] enabled`, on each network whose zone lets them
//! ([`config::Lan::unifi`]):
//!
//! - TCP 8080: devices POST their reports to `/inform`;
//!   `unifi_control::Control` says what to answer (404 to a device that is
//!   not ours: it keeps trying).
//! - UDP 10001: announcements of devices in factory state (broadcast; they
//!   also go to a multicast group, which the router does not join).
//! - `unifi` in the network's DNS is the router (`net::services`): where a
//!   factory device reports by itself.
//!
//! Bounded, as anyone on the network can connect: [`CONNS`] connections per
//! network, one always listening (`proto_dns::tcp::evict`), each at most
//! [`HARD_MS`], a body of at most `MAX_PACKET`; reports of unknown devices
//! are opened at a bounded rate (`unifi_control::OTHERS_PER_SEC`).
//!
//! Finding only (step 4): nothing adopts a device yet.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use proto_dns::tcp::Slot;
use proto_http::{Method, Parser, json_str};
use proto_tcp::{Handle, Socket, State, Tcp};
use unifi_control::{Control, Now, Place};
use unifi_proto::packet::MAX_PACKET;
use unifi_proto::{CONTENT_TYPE, INFORM_PATH, INFORM_PORT, discovery};

use crate::net::local::{self, Ends};
use crate::net::svc::HostIf;
use crate::{config, println, timer};

/// Connections per network. A device opens one for each report.
const CONNS: usize = 4;
const RX_BUF: usize = 8 * 1024;
const TX_BUF: usize = 8 * 1024;
const MAX_HEAD: usize = 2 * 1024;
/// A connection ends after this long, finished or not.
const HARD_MS: u64 = 15_000;

fn now_ms() -> u64 {
    timer::uptime().as_millis() as u64
}

struct Conn {
    sock: Handle,
    /// Not listening since then.
    taken: Option<u64>,
    source: Option<IpAddr>,
    parser: Parser,
    /// Status to answer instead of reading the body as a report.
    refused: Option<u16>,
    body: Vec<u8>,
    /// The answer, and how much of it is sent.
    out: Option<(Vec<u8>, usize)>,
}

fn socket() -> Socket {
    let mut s = Socket::new(RX_BUF, TX_BUF);
    s.set_timeout(Some(10_000)); // unacknowledged data, ms
    s.listen(INFORM_PORT).expect("unifi: listen :8080/tcp");
    s
}

impl Conn {
    fn new(sock: Handle) -> Conn {
        Conn {
            sock,
            taken: None,
            source: None,
            parser: Parser::new(MAX_HEAD, MAX_PACKET),
            refused: None,
            body: Vec::new(),
            out: None,
        }
    }

    fn answer(&mut self, status: u16, body: &[u8]) {
        self.out = Some((proto_http::response(status, CONTENT_TYPE, &[], body), 0));
        self.body = Vec::new();
    }

    /// Reads what arrived; the whole report once it is complete.
    fn read(&mut self, s: &mut Socket) -> Option<Vec<u8>> {
        let mut buf = [0u8; 1024];
        while self.out.is_none() && s.can_recv() {
            let n = s.recv_slice(&mut buf).ok().filter(|&n| n > 0)?;
            let step = match self.parser.push(&buf[..n]) {
                Ok(step) => step,
                Err(e) => {
                    self.answer(e.status(), b"");
                    return None;
                }
            };
            if let Some(head) = &step.head {
                self.refused = match (head.path == INFORM_PATH, head.method == Method::Post) {
                    (true, true) => None,
                    (true, false) => Some(405),
                    (false, _) => Some(404),
                };
                // Waits for this before it sends the body.
                if self.refused.is_none() && head.header("expect").is_some() {
                    let _ = s.send_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                }
            }
            if self.refused.is_none() {
                self.body.extend_from_slice(step.body);
            }
            if let Some(status) = self.refused {
                self.answer(status, b"");
            } else if step.done {
                return Some(core::mem::take(&mut self.body));
            }
        }
        None
    }

    fn flush(&mut self, s: &mut Socket) {
        let Some((out, sent)) = &mut self.out else { return };
        if *sent < out.len()
            && let Ok(n) = s.send_slice(&out[*sent..])
        {
            *sent += n;
            if *sent == out.len() {
                s.close();
            }
        }
    }
}

/// One network's ports.
struct Net {
    name: String,
    /// Its link: the index in `HostIf`s.
    host: usize,
    conns: Vec<Conn>,
}

impl Net {
    fn open(name: &str, host: usize, sockets: &mut Tcp) -> Net {
        local::bind(host as fwd::IfIndex, discovery::PORT);
        println!("  unifi           : {name}: devices on tcp {INFORM_PORT}, udp {}", discovery::PORT);
        let conns = (0..CONNS).map(|_| Conn::new(sockets.add(socket()))).collect();
        Net { name: name.into(), host, conns }
    }

    fn close(self, sockets: &mut Tcp) {
        local::unbind(self.host as fwd::IfIndex, discovery::PORT);
        for c in self.conns {
            sockets.remove(c.sock);
        }
    }

    /// Every connection taken: the one `evict` picks goes.
    fn keep_one_listening(&mut self, sockets: &mut Tcp) {
        let mut slots = [Slot { free: true, source: None, busy: false, last_ms: 0 }; CONNS];
        for (slot, c) in slots.iter_mut().zip(&self.conns) {
            *slot = Slot {
                free: sockets.get(c.sock).state() == State::Listen,
                source: c.source.map(auth::source_key),
                busy: c.out.is_some(),
                last_ms: c.taken.unwrap_or(0),
            };
        }
        if let Some(i) = proto_dns::tcp::evict(&slots) {
            let c = &mut self.conns[i];
            let s = sockets.get_mut(c.sock);
            s.abort();
            let _ = s.listen(INFORM_PORT);
            *c = Conn::new(c.sock);
        }
    }
}

pub struct Unifi {
    control: Control,
    nets: Vec<Net>,
    reports: u64,
    announcements: u64,
}

impl Unifi {
    pub fn new(hosts: &mut [HostIf], links: &[usize]) -> Unifi {
        // Where devices report: sent to adopted ones only, and there are
        // none yet.
        let control = Control::new(INFORM_PATH, Vec::new()).expect("a plain address");
        let mut me = Unifi { control, nets: Vec::new(), reports: 0, announcements: 0 };
        me.reconfigure(hosts, links);
        me
    }

    /// Follows the config; network `k` of `config::networks` is on
    /// `hosts[links[k]]`.
    pub fn reconfigure(&mut self, hosts: &mut [HostIf], links: &[usize]) {
        let want: Vec<(String, usize)> =
            config::networks().into_iter().zip(links).filter(|(n, _)| n.unifi).map(|(n, &l)| (n.name, l)).collect();
        // Closed first: a link may change its network.
        for net in core::mem::take(&mut self.nets) {
            if want.iter().any(|(n, l)| *n == net.name && *l == net.host) {
                self.nets.push(net);
            } else {
                println!("  unifi           : {}: off", net.name);
                let sockets = &mut hosts[net.host].tcp;
                net.close(sockets);
            }
        }
        for (name, link) in &want {
            if !self.nets.iter().any(|n| n.host == *link) {
                self.nets.push(Net::open(name, *link, &mut hosts[*link].tcp));
            }
        }
    }

    pub fn step(&mut self, hosts: &mut [HostIf]) {
        for net in &mut self.nets {
            while let Some(d) = local::recv(net.host as fwd::IfIndex, discovery::PORT) {
                let ip = match d.ends {
                    Ends::V4(e) => IpAddr::V4(e.src),
                    Ends::V6(e) => IpAddr::V6(e.src),
                };
                if let Some(a) = discovery::parse(&d.payload) {
                    self.announcements += 1;
                    self.control.announced(a, Place { ip, network: net.name.clone() }, now());
                }
            }
            let sockets = &mut hosts[net.host].tcp;
            for c in &mut net.conns {
                let s = sockets.get_mut(c.sock);
                if !s.is_open() {
                    let _ = s.listen(INFORM_PORT);
                    *c = Conn::new(c.sock);
                    continue;
                }
                if s.state() == State::Listen {
                    continue;
                }
                let since = *c.taken.get_or_insert_with(now_ms);
                if now_ms().saturating_sub(since) >= HARD_MS {
                    s.abort();
                    continue;
                }
                c.source = s.remote_endpoint().map(|r| r.ip());
                if let (Some(report), Some(ip)) = (c.read(s), c.source) {
                    self.reports += 1;
                    let mut iv = [0; 16];
                    iv[..8].copy_from_slice(&crate::entropy::u64().to_le_bytes());
                    iv[8..].copy_from_slice(&crate::entropy::u64().to_le_bytes());
                    let a = self.control.inform(&report, Place { ip, network: net.name.clone() }, iv, now());
                    match a.body {
                        Some(b) => c.answer(200, &b),
                        None => c.answer(404, b""),
                    }
                }
                // The client is gone or done without a whole request.
                if c.out.is_none() && !s.may_recv() && !s.can_recv() && s.state() == State::CloseWait {
                    s.abort();
                }
                c.flush(s);
            }
            net.keep_one_listening(sockets);
        }
    }

    /// When [`Self::step`] must run without traffic (ms since boot).
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.nets.iter().flat_map(|n| &n.conns).filter_map(|c| c.taken).min().map(|t| t + HARD_MS)
    }

    /// `/api/status` `unifi`; `null` while it is off.
    pub fn status_json(&self) -> String {
        if self.nets.is_empty() {
            return "null".into();
        }
        let now = now();
        let nets: Vec<String> = self.nets.iter().map(|n| json_str(&n.name)).collect();
        let waiting: Vec<String> = self
            .control
            .others(now)
            .map(|o| {
                let m = o.mac;
                format!(
                    "{{\"mac\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\",\"model\":{},\"version\":{},\"hostname\":{},\"ip\":\"{}\",\"network\":{},\"factory\":{},\"reports\":{},\"seen_s\":{}}}",
                    m[0], m[1], m[2], m[3], m[4], m[5],
                    json_str(&o.model),
                    json_str(&o.version),
                    json_str(&o.hostname),
                    o.place.ip,
                    json_str(&o.place.network),
                    o.factory,
                    o.informs,
                    now.mono_ms.saturating_sub(o.seen_ms) / 1000
                )
            })
            .collect();
        format!(
            "{{\"networks\":[{}],\"reports\":{},\"announcements\":{},\"waiting\":[{}]}}",
            nets.join(","),
            self.reports,
            self.announcements,
            waiting.join(",")
        )
    }
}

fn now() -> Now {
    let unix_ms = crate::wallclock::now().map_or(0, |t| (t.0 / 1_000_000).try_into().unwrap_or(0));
    Now { mono_ms: now_ms(), unix_ms }
}
