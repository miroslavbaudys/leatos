//! DNS over TCP to the upstreams (RFC 7766 §5): a UDP answer that came
//! back truncated (TC, above the 1232 bytes the resolver asks for) is
//! asked again over TCP, one connection per query, closed after its
//! answer. The resolver decides (`Action::UpstreamTcp`) and takes the
//! answer (`Resolver::handle_upstream_tcp`) or the failure
//! (`Resolver::upstream_tcp_failed`: its clients get the truncated
//! answer); its `tcp_timeout_ms` bounds the wait, [`DEADLINE`] the
//! connection. Not with `dns.tls` (no UDP upstream there).
//!
//! Local ports: random in 61000–64999 (router-local client range), open
//! in `shared::TCP_CLIENT_PORTS` while the socket exists, so the
//! forwarder lets the server's segments in (the upstreams may come from
//! the WAN's lease, so not by `Policy::router_tcp_peers`). Boot argument
//! `dns_up_tcp=0`: never asked again (the lab's negative control).

use crate::net::shared::TCP_CLIENT_PORTS;
use crate::net::svc::HostIf;
use crate::timer;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;
use proto_dns::tcp::Exchange;
use proto_tcp::{Handle as SocketHandle, Socket, State as TcpState};

/// Connect, query and whole answer; past it the connection is aborted
/// (the resolver gave up at its `tcp_timeout_ms` already).
const DEADLINE: Duration = Duration::from_secs(5);
/// A closed connection's socket is removed after this at the latest.
const LINGER: Duration = Duration::from_secs(2);
/// Connections at once that wait for an answer; a retry beyond them fails
/// at once.
const MAX_CONNS: usize = 16;
/// Sockets with those that only close: beyond them the oldest of these goes.
const MAX_SOCKETS: usize = 32;
/// Receive buffer: the answer is read as it comes (at most 64 KiB).
const RX_BUF: usize = 16 * 1024;
const TX_BUF: usize = 2 * 1024;
const PORT_BASE: u16 = 61_000;
const PORT_SPAN: u16 = 4_000;

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    pub queries: u64,
    pub answers: u64,
    /// Refused, reset, closed or timed out before a whole answer.
    pub failures: u64,
    /// Not tried: no WAN address or [`MAX_CONNS`] open.
    pub busy: u64,
}

struct Conn {
    sock: SocketHandle,
    port: u16,
    server: IpAddr,
    id: u16,
    /// The framed query, until the connection takes it.
    out: Vec<u8>,
    ex: Exchange,
    opened: timer::Instant,
    /// Answered or failed: only closing.
    done: bool,
}

/// Answers (server, message) and failed queries (server, ID).
pub type Outcome = (Vec<(IpAddr, Vec<u8>)>, Vec<(IpAddr, u16)>);

pub struct UpTcp {
    conns: Vec<Conn>,
    pub n: Counters,
}

fn later(from: timer::Instant, d: Duration) -> timer::Instant {
    from.checked_add(d).unwrap_or(from)
}

impl UpTcp {
    pub fn new() -> Self {
        UpTcp { conns: Vec::new(), n: Counters::default() }
    }

    fn free_port() -> u16 {
        loop {
            let p = PORT_BASE + (crate::entropy::u64() % u64::from(PORT_SPAN)) as u16;
            if !TCP_CLIENT_PORTS.is_open(p) {
                return p;
            }
        }
    }

    /// Ask `query` of `to` over a new connection; `false`: not possible
    /// now (the caller tells the resolver it failed).
    pub fn send(&mut self, wan: &mut HostIf, to: SocketAddr, query: &[u8]) -> bool {
        let (Ok(h), Some(out)) = (proto_dns::wire::Header::parse(query), Exchange::frame(query)) else {
            return false;
        };
        let waiting = self.conns.iter().filter(|c| !c.done).count();
        let Some(source) = wan.link.source_for(to.ip()).filter(|_| waiting < MAX_CONNS) else {
            self.n.busy += 1;
            return false;
        };
        if self.conns.len() >= MAX_SOCKETS
            && let Some((i, _)) = self.conns.iter().enumerate().filter(|(_, c)| c.done).min_by_key(|(_, c)| c.opened)
        {
            Self::remove(wan, self.conns.remove(i));
        }
        let port = Self::free_port();
        let mut s = Socket::new(RX_BUF, TX_BUF);
        s.set_timeout(Some(DEADLINE.as_millis() as u64));
        if s.connect(SocketAddr::new(source, port), to).is_err() {
            self.n.busy += 1;
            return false;
        }
        TCP_CLIENT_PORTS.open(port);
        let sock = wan.tcp.add(s);
        self.n.queries += 1;
        let opened = timer::Instant::now();
        self.conns.push(Conn { sock, port, server: to.ip(), id: h.id, out, ex: Exchange::new(), opened, done: false });
        true
    }

    fn remove(wan: &mut HostIf, c: Conn) {
        wan.tcp.get_mut(c.sock).abort();
        wan.tcp.remove(c.sock);
        TCP_CLIENT_PORTS.close(c.port);
    }

    /// Move bytes; returns the answers (server, message) and the failed
    /// queries (server, ID).
    pub fn step(&mut self, wan: &mut HostIf) -> Outcome {
        let mut answers = Vec::new();
        let mut failed = Vec::new();
        let now = timer::Instant::now();
        let mut buf = [0u8; 2048];
        for c in &mut self.conns {
            let s = wan.tcp.get_mut(c.sock);
            if c.done {
                continue;
            }
            while !c.out.is_empty() && s.can_send() {
                match s.send_slice(&c.out) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        c.out.drain(..n);
                    }
                }
            }
            let mut answer = None;
            let mut bad = false;
            while answer.is_none() && !bad && s.can_recv() {
                match s.recv_slice(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => match c.ex.push(&buf[..n]) {
                        Ok(a) => answer = a,
                        Err(_) => bad = true,
                    },
                }
            }
            if let Some(a) = answer {
                self.n.answers += 1;
                answers.push((c.server, a));
                s.close();
                c.done = true;
                c.opened = now;
                continue;
            }
            let gone = matches!(
                s.state(),
                TcpState::Closed | TcpState::CloseWait | TcpState::TimeWait | TcpState::Closing | TcpState::LastAck
            );
            if bad || gone || now >= later(c.opened, DEADLINE) {
                self.n.failures += 1;
                failed.push((c.server, c.id));
                s.abort();
                c.done = true;
                c.opened = now;
            }
        }
        // Sockets on their way out.
        self.conns.retain(|c| {
            if !c.done {
                return true;
            }
            let s = wan.tcp.get_mut(c.sock);
            let finished = s.state() == TcpState::Closed || now >= later(c.opened, LINGER);
            if finished {
                s.abort();
                wan.tcp.remove(c.sock);
                TCP_CLIENT_PORTS.close(c.port);
            }
            !finished
        });
        (answers, failed)
    }

    /// The WAN went down or changed address, or `dns.tls` was switched on:
    /// every connection ends. The queries that waited (server, ID).
    pub fn drop_all(&mut self, wan: &mut HostIf) -> Vec<(IpAddr, u16)> {
        let mut failed = Vec::new();
        for c in self.conns.drain(..) {
            if !c.done {
                self.n.failures += 1;
                failed.push((c.server, c.id));
            }
            Self::remove(wan, c);
        }
        failed
    }

    /// When [`Self::step`] must run again.
    pub fn next_deadline(&self) -> Option<timer::Instant> {
        self.conns
            .iter()
            .map(|c| later(c.opened, if c.done { LINGER } else { DEADLINE }))
            .min()
    }
}
