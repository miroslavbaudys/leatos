//! One DNS-over-TLS connection (RFC 7858), sans-IO: TCP bytes in and out,
//! DNS messages in and out, on a [`Stream`].
//!
//! Queries are framed with their two-byte length (RFC 1035 §4.2.2), held
//! until the handshake is done, then sent pipelined; responses come back
//! in any order (RFC 7766 §6.2.1.1) and the resolver matches them by ID.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use rustls::Error;
use rustls::pki_types::ServerName;

use crate::stream::{MAX_QUEUED, Stream};

pub use crate::stream::State;

pub struct Conn {
    stream: Stream,
    /// Received bytes not yet a whole response.
    plain: Vec<u8>,
    responses: VecDeque<Vec<u8>>,
}

impl Conn {
    /// A connection to `name` (a host name or an IP address, checked
    /// against the certificate). The TCP connection is the caller's.
    pub fn new(config: &crate::Config, name: ServerName<'static>) -> Result<Self, Error> {
        Ok(Conn {
            stream: Stream::new(config, name)?,
            plain: Vec::new(),
            responses: VecDeque::new(),
        })
    }

    pub fn state(&self) -> &State {
        self.stream.state()
    }

    /// Accepting queries (open, or still in the handshake).
    pub fn usable(&self) -> bool {
        self.stream.usable()
    }

    /// The negotiated protocol and cipher suite, once open
    /// (`TLSv1_3 TLS13_AES_128_GCM_SHA256 X25519MLKEM768`), and whether the session was
    /// resumed.
    pub fn tls_info(&self) -> Option<alloc::string::String> {
        self.stream.tls_info()
    }

    /// What the certificate's dates were checked against (`None`: a
    /// resumed session, checked when it began).
    pub fn dates(&self) -> Option<crate::Dates> {
        self.stream.dates()
    }

    /// The certificate was checked while the clock was unknown
    /// ([`crate::verify`]): reconnect once it is known.
    pub fn opened_without_time(&self) -> bool {
        self.stream.opened_without_time()
    }

    /// Queue a DNS message (sent once the handshake is done).
    pub fn send(&mut self, msg: &[u8]) {
        let Ok(len) = u16::try_from(msg.len()) else { return };
        if msg.len() + 2 > MAX_QUEUED {
            return;
        }
        let mut framed = Vec::with_capacity(msg.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(msg);
        self.stream.send(&framed);
        self.deframe();
    }

    /// Bytes read from the TCP connection.
    pub fn receive(&mut self, tcp: &[u8]) {
        self.stream.receive(tcp);
        self.deframe();
    }

    /// The TCP connection ended (reset, closed, timed out).
    pub fn tcp_closed(&mut self) {
        self.stream.tcp_closed();
    }

    /// TLS bytes to write to the TCP connection; [`Self::consume`] what
    /// was written.
    pub fn outgoing(&self) -> &[u8] {
        self.stream.outgoing()
    }

    pub fn consume(&mut self, n: usize) {
        self.stream.consume(n);
    }

    /// The next complete DNS response.
    pub fn pop_response(&mut self) -> Option<Vec<u8>> {
        self.responses.pop_front()
    }

    /// Close cleanly: a close_notify goes out (write it, then close TCP).
    pub fn close(&mut self) {
        self.stream.close();
    }

    fn deframe(&mut self) {
        let more = self.stream.take_plain();
        if self.plain.is_empty() {
            self.plain = more;
        } else {
            self.plain.extend_from_slice(&more);
        }
        while self.plain.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([self.plain[0], self.plain[1]]));
            if self.plain.len() < 2 + len {
                break;
            }
            self.responses.push_back(self.plain[2..2 + len].to_vec());
            self.plain.drain(..2 + len);
        }
    }
}
