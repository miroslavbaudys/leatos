//! A TLS client connection as a byte stream, sans-IO: TCP bytes in and
//! out, plain bytes in and out. DNS over TLS ([`crate::Conn`]) frames DNS
//! messages on it; blocklist downloads (docs/dns-blocklists.md §5) run
//! HTTP over it.
//!
//! Data sent before the handshake ends waits (at most [`MAX_QUEUED`]
//! bytes) and goes out with the first application record. TLS records
//! being received are bounded by [`MAX_INCOMING`]; plain bytes collect until
//! [`Stream::take_plain`].

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{AppDataRecord, ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use rustls::Error;

/// TLS bytes waiting to be processed: a record is at most 16 KiB plus
/// overhead, so more than this means a peer that never completes one.
pub const MAX_INCOMING: usize = 64 * 1024;
/// Plain bytes waiting for the handshake.
pub const MAX_QUEUED: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    /// TCP is up (or coming up), the TLS handshake runs.
    Handshaking,
    /// Data goes out as soon as it is sent.
    Open,
    /// Closed by either side ([`Stream::peer_closed`] tells which); nothing
    /// more to send.
    Closed,
    /// The handshake or the connection failed (a bad certificate, a
    /// protocol error): close the TCP connection.
    Failed(Error),
}

pub struct Stream {
    tls: UnbufferedClientConnection,
    verifier: Arc<crate::verify::DotVerifier>,
    dates: Option<crate::Dates>,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    queued: Vec<u8>,
    plain: Vec<u8>,
    state: State,
    without_time: bool,
    /// The server sent a close_notify.
    peer_closed: bool,
}

/// What one round of rustls' state machine asked for.
enum Step {
    Again,
    Stop,
    Open,
    Closed,
    Fail(Error),
}

impl Stream {
    /// A connection to `name` (a host name or an IP address, checked
    /// against the certificate). The TCP connection is the caller's.
    pub fn new(config: &crate::Config, name: ServerName<'static>) -> Result<Self, Error> {
        let without_time = config.clock.now().is_none();
        let settings = if without_time { &config.undated } else { &config.tls };
        let tls = UnbufferedClientConnection::new(settings.clone(), name)?;
        let mut c = Stream {
            tls,
            verifier: config.verifier.clone(),
            dates: None,
            incoming: Vec::new(),
            outgoing: Vec::new(),
            queued: Vec::new(),
            plain: Vec::new(),
            state: State::Handshaking,
            without_time,
            peer_closed: false,
        };
        c.drive(); // the ClientHello
        Ok(c)
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Accepting data to send (open, or still in the handshake).
    pub fn usable(&self) -> bool {
        matches!(self.state, State::Handshaking | State::Open)
    }

    /// The negotiated protocol, cipher suite and key exchange group, once
    /// open (`TLSv1_3 TLS13_AES_128_GCM_SHA256 X25519MLKEM768`), and whether the session was
    /// resumed.
    pub fn tls_info(&self) -> Option<alloc::string::String> {
        let v = self.tls.protocol_version()?;
        let s = self.tls.negotiated_cipher_suite()?;
        let resumed = self.tls.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        // A resumed TLS 1.2 session has no key exchange.
        let kx = self.tls.negotiated_key_exchange_group().map(|g| alloc::format!(" {:?}", g.name())).unwrap_or_default();
        Some(alloc::format!("{v:?} {:?}{kx}{}", s.suite(), if resumed { ", resumed" } else { "" }))
    }

    /// What the certificate's dates were checked against (`None`: a
    /// resumed session, checked when it began).
    pub fn dates(&self) -> Option<crate::Dates> {
        self.dates
    }

    /// The connection was begun while the clock was unknown, its
    /// certificate checked without it ([`crate::verify`]): reconnect once
    /// it is known.
    pub fn opened_without_time(&self) -> bool {
        self.without_time
    }

    /// Queue `data` (sent once the handshake is done): false if the
    /// stream is not usable or more than [`MAX_QUEUED`] would wait.
    pub fn send(&mut self, data: &[u8]) -> bool {
        if !self.usable() || self.queued.len() + data.len() > MAX_QUEUED {
            return false;
        }
        self.queued.extend_from_slice(data);
        self.drive();
        true
    }

    /// Bytes read from the TCP connection.
    pub fn receive(&mut self, tcp: &[u8]) {
        if self.incoming.len() + tcp.len() > MAX_INCOMING {
            self.state = State::Failed(Error::General("TLS: oversized record".into()));
            return;
        }
        self.incoming.extend_from_slice(tcp);
        self.drive();
    }

    /// The TCP connection ended (reset, closed, timed out).
    pub fn tcp_closed(&mut self) {
        if self.usable() {
            self.state = State::Closed;
        }
    }

    /// TLS bytes to write to the TCP connection; [`Self::consume`] what
    /// was written.
    pub fn outgoing(&self) -> &[u8] {
        &self.outgoing
    }

    pub fn consume(&mut self, n: usize) {
        self.outgoing.drain(..n.min(self.outgoing.len()));
    }

    /// The plain bytes received so far (taken: the next call returns only
    /// newer ones).
    pub fn take_plain(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.plain)
    }

    /// The server closed with a close_notify: everything it sent has
    /// arrived. A TCP connection that ended without one
    /// ([`Self::tcp_closed`]) may have been cut short.
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Close cleanly: a close_notify goes out (write it, then close TCP).
    pub fn close(&mut self) {
        if self.state == State::Open {
            self.queued.clear();
            self.close_notify();
        }
        if self.usable() {
            self.state = State::Closed;
        }
    }

    fn close_notify(&mut self) {
        let UnbufferedStatus { state, .. } = self.tls.process_tls_records(&mut []);
        if let Ok(ConnectionState::WriteTraffic(mut w)) = state {
            let _ = grow(&mut self.outgoing, |buf| w.queue_close_notify(buf).map_err(Grow::from));
        }
    }

    /// Run rustls until it needs more bytes from the server.
    fn drive(&mut self) {
        while self.usable() {
            let step = self.step();
            match step {
                Step::Again => continue,
                Step::Stop => break,
                Step::Open => {
                    if self.state == State::Handshaking {
                        // A resumed session skipped the certificate check.
                        let full = self.tls.handshake_kind() != Some(rustls::HandshakeKind::Resumed);
                        self.dates = if full { self.verifier.last_dates() } else { None };
                        self.state = State::Open;
                    }
                    break;
                }
                Step::Closed => {
                    self.peer_closed = true;
                    self.state = State::Closed;
                    break;
                }
                Step::Fail(e) => {
                    self.state = State::Failed(e);
                    break;
                }
            }
        }
    }

    fn step(&mut self) -> Step {
        let UnbufferedStatus { mut discard, state } = self.tls.process_tls_records(&mut self.incoming);
        let step = match state {
            Err(e) => Step::Fail(e),
            Ok(ConnectionState::ReadTraffic(mut r)) => {
                let mut step = Step::Again;
                while let Some(rec) = r.next_record() {
                    match rec {
                        Ok(AppDataRecord { discard: d, payload }) => {
                            discard += d;
                            self.plain.extend_from_slice(payload);
                        }
                        Err(e) => {
                            step = Step::Fail(e);
                            break;
                        }
                    }
                }
                step
            }
            Ok(ConnectionState::EncodeTlsData(mut e)) => {
                match grow(&mut self.outgoing, |buf| e.encode(buf).map_err(Grow::from)) {
                    Ok(()) => Step::Again,
                    Err(e) => Step::Fail(e),
                }
            }
            // The bytes stay in `outgoing` until the caller writes them.
            Ok(ConnectionState::TransmitTlsData(t)) => {
                t.done();
                Step::Again
            }
            Ok(ConnectionState::BlockedHandshake) => Step::Stop,
            Ok(ConnectionState::WriteTraffic(mut w)) => {
                if self.queued.is_empty() {
                    Step::Open
                } else {
                    let q = &self.queued;
                    match grow(&mut self.outgoing, |buf| w.encrypt(q, buf).map_err(Grow::from)) {
                        Ok(()) => {
                            self.queued.clear();
                            Step::Open
                        }
                        Err(e) => Step::Fail(e),
                    }
                }
            }
            Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => Step::Closed,
            Ok(_) => Step::Stop,
        };
        self.incoming.drain(..discard.min(self.incoming.len()));
        step
    }
}

/// Why an encode or encrypt into the outgoing buffer stopped.
enum Grow {
    Need(usize),
    Fail(Error),
}

impl From<EncodeError> for Grow {
    fn from(e: EncodeError) -> Self {
        match e {
            EncodeError::InsufficientSize(s) => Grow::Need(s.required_size),
            other => Grow::Fail(Error::General(alloc::format!("TLS encode: {other}"))),
        }
    }
}

impl From<EncryptError> for Grow {
    fn from(e: EncryptError) -> Self {
        match e {
            EncryptError::InsufficientSize(s) => Grow::Need(s.required_size),
            other => Grow::Fail(Error::General(alloc::format!("TLS encrypt: {other}"))),
        }
    }
}

/// Append what `f` writes to `out`, growing the space until it fits.
fn grow(out: &mut Vec<u8>, mut f: impl FnMut(&mut [u8]) -> Result<usize, Grow>) -> Result<(), Error> {
    let start = out.len();
    let mut room = 1024;
    loop {
        out.resize(start + room, 0);
        match f(&mut out[start..]) {
            Ok(n) => {
                out.truncate(start + n);
                return Ok(());
            }
            Err(Grow::Need(n)) if n > room => room = n,
            Err(Grow::Need(_)) => {
                out.truncate(start);
                return Err(Error::General("TLS: buffer size".into()));
            }
            Err(Grow::Fail(e)) => {
                out.truncate(start);
                return Err(e);
            }
        }
    }
}
