//! DNS over TCP from clients (RFC 7766, RFC 1035 §4.2.2): port 53 on each
//! network's address, next to the UDP socket (`net::services`).
//!
//! A client asks over TCP when a UDP answer came back truncated (TC: too
//! big for 512 bytes, or for its EDNS size), or always (some resolvers,
//! `dig +tcp`). Each message is preceded by its length (two bytes); a
//! connection may carry several queries, and answers may come back in any
//! order (pipelining, RFC 7766 §6.2.1.1), each as soon as the resolver has
//! it.
//!
//! Bounded: [`CONNS`] connections per network, and one always listens:
//! when the last is taken, [`proto_dns::tcp::evict`] picks a connection to
//! abort, from the source holding the most (docs/security-audit.md §5 item
//! 14; boot argument `dns_tcp_evict=0` turns that off, the lab's negative
//! control: then more are refused with a RST by `proto_tcp`). The framing
//! and its limits (query size, unanswered queries, answers waiting) are
//! `proto_dns::tcp`, which
//! the `dns_tcp` fuzz target covers. A connection with nothing to answer is
//! closed after [`IDLE_MS`] without traffic; one still waiting after
//! [`HARD_MS`] is aborted.
//!
//! The boot argument `dns_tcp=0` opens no listeners (`config::dns_tcp`).

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::sync::atomic::{AtomicU64, Ordering};
use proto_dns::tcp::{Framing, Slot};
use proto_tcp::{Handle as SocketHandle, Socket, State, Tcp as SocketSet};

const PORT: u16 = 53;
/// Connections per network.
pub const CONNS: usize = 8;
const RX_BUF: usize = 2048;
const TX_BUF: usize = 16 * 1024;
/// A connection with nothing outstanding is closed after this long
/// without traffic.
pub const IDLE_MS: u64 = 10_000;
/// Any connection is aborted after this long without traffic (the
/// resolver answers or fails every query well before).
pub const HARD_MS: u64 = 30_000;

/// Connections accepted since boot (all networks; `/api/status`).
static ACCEPTED: AtomicU64 = AtomicU64::new(0);
/// Connections aborted to keep a slot listening (all networks).
static EVICTED: AtomicU64 = AtomicU64::new(0);

pub fn accepted() -> u64 {
    ACCEPTED.load(Ordering::Relaxed)
}

pub fn evicted() -> u64 {
    EVICTED.load(Ordering::Relaxed)
}

struct Conn {
    sock: SocketHandle,
    /// The client, once connected (answers are routed by it).
    remote: Option<SocketAddr>,
    /// The address the client connected to, once connected: the router's,
    /// or an outside server's for a redirect to the router. Answers find
    /// their connection by both ends: one client port may hold a
    /// connection to the router and one to a redirected server at once.
    local: Option<IpAddr>,
    /// Queries in, answers out (`proto_dns::tcp`).
    framing: Framing,
    /// Last traffic (ms since boot); before the client is connected, when
    /// the socket stopped listening.
    last_ms: u64,
    /// The socket is not listening (a handshake or a connection).
    taken: bool,
    /// We sent our FIN: `proto_tcp` finishes the connection.
    closing: bool,
    /// The client has not acknowledged all of its answers.
    unsent: bool,
}

impl Conn {
    fn reset(&mut self) {
        self.remote = None;
        self.local = None;
        self.taken = false;
        self.framing.reset();
        self.closing = false;
        self.unsent = false;
    }

    /// Move queued answers into the socket.
    fn flush(&mut self, s: &mut Socket) {
        let out = self.framing.pending_out();
        if out.is_empty() || !s.may_send() {
            return;
        }
        if let Ok(n) = s.send_slice(out) {
            self.framing.consume_out(n);
        }
    }
}

/// One network's TCP port 53.
pub struct Listener {
    conns: Vec<Conn>,
}

fn socket() -> Socket {
    let mut s = Socket::new(RX_BUF, TX_BUF);
    s.set_timeout(Some(10_000)); // unacknowledged data, ms
    s.listen(PORT).expect("dns: listen :53/tcp");
    s
}

impl Listener {
    pub fn open(sockets: &mut SocketSet) -> Self {
        let conns = (0..CONNS)
            .map(|_| Conn {
                sock: sockets.add(socket()),
                remote: None,
                local: None,
                framing: Framing::new(),
                last_ms: 0,
                taken: false,
                closing: false,
                unsent: false,
            })
            .collect();
        Self { conns }
    }

    /// The network went away: its sockets too (open connections end
    /// without a FIN; the interface is gone or readdressed anyway).
    pub fn close(self, sockets: &mut SocketSet) {
        for c in self.conns {
            sockets.remove(c.sock);
        }
    }

    /// Whole queries received since the last call: (client, the address
    /// it connected to, message without its length).
    pub fn recv(&mut self, sockets: &mut SocketSet, now_ms: u64) -> Vec<(SocketAddr, IpAddr, Vec<u8>)> {
        let mut queries = Vec::new();
        let mut buf = [0u8; 512];
        for c in &mut self.conns {
            let s = sockets.get_mut(c.sock);
            let connected = matches!(
                s.state(),
                State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait
            );
            if c.remote.is_none() && connected {
                let (Some(ep), Some(me)) = (s.remote_endpoint(), s.local_endpoint()) else { continue };
                c.remote = Some(ep);
                c.local = Some(me.ip());
                c.last_ms = now_ms;
                ACCEPTED.fetch_add(1, Ordering::Relaxed);
            }
            let (Some(client), Some(local)) = (c.remote, c.local) else { continue };
            // Queries that waited for answers to make room come out first.
            match c.framing.push(&[]) {
                Ok(qs) => queries.extend(qs.into_iter().map(|q| (client, local, q))),
                Err(_) => {
                    s.abort();
                    continue;
                }
            }
            while c.framing.wants_input() && s.can_recv() {
                let Ok(n) = s.recv_slice(&mut buf) else { break };
                if n == 0 {
                    break;
                }
                c.last_ms = now_ms;
                match c.framing.push(&buf[..n]) {
                    Ok(qs) => queries.extend(qs.into_iter().map(|q| (client, local, q))),
                    Err(_) => {
                        s.abort(); // not DNS, or more than a query
                        break;
                    }
                }
            }
        }
        queries
    }

    /// An answer for `to` on its connection to `local` (the address the
    /// client asked; `None`: any of the client's, for answers that do not
    /// know it): framed and sent. False if no connection of this network
    /// has that client (it went away).
    pub fn send(&mut self, sockets: &mut SocketSet, to: SocketAddr, local: Option<IpAddr>, data: &[u8], now_ms: u64) -> bool {
        let mine = |c: &Conn| c.remote == Some(to) && local.is_none_or(|l| c.local == Some(l));
        let Some(c) = self.conns.iter_mut().find(|c| mine(c)) else {
            return false;
        };
        let s = sockets.get_mut(c.sock);
        c.last_ms = now_ms;
        // Queries that waited behind the outstanding limit come out on the
        // next `recv`.
        if c.framing.answer(data).is_err() {
            s.abort(); // the client does not read its answers
            return true;
        }
        c.flush(s);
        true
    }

    /// Queued answers out, finished connections closed, closed sockets
    /// listening again. Pending queries of a remaining message are read on
    /// the next [`Self::recv`].
    pub fn step(&mut self, sockets: &mut SocketSet, link: &fwd::local::LocalLink, now_ms: u64) {
        for c in &mut self.conns {
            let s = sockets.get_mut(c.sock);
            if !s.is_open() {
                c.reset();
                let _ = s.listen(PORT);
                continue;
            }
            if c.remote.is_none() {
                // Listening (again, after a handshake that failed), or a
                // handshake under way (since now).
                if s.state() == State::Listen {
                    c.taken = false;
                } else if !c.taken {
                    c.taken = true;
                    c.last_ms = now_ms;
                }
                continue;
            }
            c.flush(s);
            let idle = now_ms.saturating_sub(c.last_ms);
            c.unsent = s.send_queue() > 0;
            let done = c.framing.idle() && !c.unsent;
            let peer_closed = s.state() == State::CloseWait;
            if idle > HARD_MS {
                // Listening at once: `keep_one_listening` cuts nobody then.
                s.abort();
                c.reset();
                let _ = s.listen(PORT);
            } else if !c.closing && done && (peer_closed || idle > IDLE_MS) {
                // The client closed its side and has every answer, or it
                // has been quiet too long: our FIN.
                s.close();
                c.closing = true;
            }
        }
        if crate::config::dns_tcp_evict() {
            self.keep_one_listening(sockets, link);
        }
    }

    /// Every slot taken: abort the one [`proto_dns::tcp::evict`] picks, so
    /// the next client gets in.
    fn keep_one_listening(&mut self, sockets: &mut SocketSet, link: &fwd::local::LocalLink) {
        if self.conns.iter().any(|c| sockets.get(c.sock).state() == State::Listen) {
            return; // the common case: nothing to build
        }
        let mut slots = [Slot { free: true, source: None, busy: false, last_ms: 0 }; CONNS];
        for (slot, c) in slots.iter_mut().zip(&self.conns) {
            let s = sockets.get(c.sock);
            *slot = Slot {
                free: s.state() == State::Listen,
                source: c.remote.map(|r| {
                    auth::source_key(r.ip(), matches!(r.ip(), core::net::IpAddr::V6(a) if link.on_link6(a)))
                }),
                busy: !c.framing.idle() || s.send_queue() > 0,
                last_ms: c.last_ms,
            };
        }
        let Some(i) = proto_dns::tcp::evict(&slots) else { return };
        let c = &mut self.conns[i];
        let s = sockets.get_mut(c.sock);
        s.abort();
        c.reset();
        let _ = s.listen(PORT);
        EVICTED.fetch_add(1, Ordering::Relaxed);
    }

    /// When [`Self::step`] must run without traffic (a timeout).
    pub fn next_deadline(&self) -> Option<u64> {
        self.conns
            .iter()
            .filter(|c| c.remote.is_some())
            .map(|c| {
                let busy = c.closing || c.unsent || !c.framing.idle();
                c.last_ms + if busy { HARD_MS } else { IDLE_MS } + 1
            })
            .min()
    }

    /// Connections open now.
    pub fn open_conns(&self) -> usize {
        self.conns.iter().filter(|c| c.remote.is_some()).count()
    }
}
