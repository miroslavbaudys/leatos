//! DNS over TCP framing for one client connection (RFC 7766, RFC 1035
//! §4.2.2): each message is preceded by its length (two bytes); a
//! connection may carry several queries, answered in any order
//! (pipelining). Sans-IO: received bytes in, whole queries out; answers in,
//! framed bytes out. The kernel's `net::dns_tcp` moves the bytes.
//! [`Exchange`] is the other side: the router's one query to an upstream
//! over TCP after a truncated UDP answer (`net::dns_up_tcp`).
//!
//! Bounded: queries up to [`MAX_QUERY`] bytes (a length outside
//! 12..=`MAX_QUERY` is not DNS, or more than a query: [`Abort::BadLength`]),
//! at most [`MAX_OUTSTANDING`] unanswered queries (then [`Framing::wants_input`]
//! is false and the caller stops reading: TCP's window holds the client
//! back), at most [`MAX_OUT`] bytes of answers waiting for the client to
//! read ([`Abort::TooMuchOut`]).

use alloc::vec::Vec;

/// Largest query accepted (a query is one question, maybe an OPT record).
pub const MAX_QUERY: usize = 1024;
/// Unanswered queries per connection before reading pauses.
pub const MAX_OUTSTANDING: u16 = 16;
/// Answers queued for the client, framed.
pub const MAX_OUT: usize = 128 * 1024;

/// Why the connection must be aborted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abort {
    /// A length outside 12..=[`MAX_QUERY`].
    BadLength,
    /// The client does not read its answers.
    TooMuchOut,
}

#[derive(Debug, Default)]
pub struct Framing {
    /// Bytes received but not yet a whole message.
    inbuf: Vec<u8>,
    /// Framed answers not yet taken by the caller ([`Self::pending_out`]).
    out: Vec<u8>,
    /// Queries handed out and not answered yet.
    outstanding: u16,
}

impl Framing {
    pub fn new() -> Self {
        Self::default()
    }

    /// The caller may read more from the connection: queries may be
    /// handed out, and at most one query plus a read chunk is buffered.
    pub fn wants_input(&self) -> bool {
        self.outstanding < MAX_OUTSTANDING && self.inbuf.len() < 2 + MAX_QUERY
    }

    /// Received bytes in (none: just take what is buffered); the whole
    /// queries out (without their length), at most up to
    /// [`MAX_OUTSTANDING`] unanswered; the rest stays buffered until
    /// [`Self::answer`]s make room and the next `push`. `Err`: abort the
    /// connection (the framing is cleared).
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, Abort> {
        self.inbuf.extend_from_slice(bytes);
        self.take()
    }

    fn take(&mut self) -> Result<Vec<Vec<u8>>, Abort> {
        let mut queries = Vec::new();
        while self.inbuf.len() >= 2 && self.outstanding < MAX_OUTSTANDING {
            let len = usize::from(u16::from_be_bytes([self.inbuf[0], self.inbuf[1]]));
            if !(12..=MAX_QUERY).contains(&len) {
                self.reset();
                return Err(Abort::BadLength);
            }
            let Some(q) = self.inbuf.get(2..2 + len) else { break };
            queries.push(q.to_vec());
            self.inbuf.drain(..2 + len);
            self.outstanding += 1;
        }
        Ok(queries)
    }

    /// An answer to one of the handed-out queries: framed and queued.
    /// Answers that cannot be framed (over 65535 bytes, which the resolver
    /// never makes) are dropped. `Err`: abort.
    pub fn answer(&mut self, data: &[u8]) -> Result<(), Abort> {
        self.outstanding = self.outstanding.saturating_sub(1);
        if let Ok(len) = u16::try_from(data.len()) {
            if self.out.len() + 2 + data.len() > MAX_OUT {
                self.reset();
                return Err(Abort::TooMuchOut);
            }
            self.out.extend_from_slice(&len.to_be_bytes());
            self.out.extend_from_slice(data);
        }
        Ok(())
    }

    /// Framed answers for the client.
    pub fn pending_out(&self) -> &[u8] {
        &self.out
    }

    /// The caller sent `n` bytes of [`Self::pending_out`].
    pub fn consume_out(&mut self, n: usize) {
        self.out.drain(..n.min(self.out.len()));
    }

    pub fn outstanding(&self) -> u16 {
        self.outstanding
    }

    /// Nothing unanswered and nothing left to send.
    pub fn idle(&self) -> bool {
        self.outstanding == 0 && self.out.is_empty()
    }

    /// Bytes buffered (both directions): bounded by the limits.
    pub fn buffered(&self) -> usize {
        self.inbuf.len() + self.out.len()
    }

    pub fn reset(&mut self) {
        self.inbuf.clear();
        self.out.clear();
        self.outstanding = 0;
    }
}

/// A server connection slot as [`evict`] sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Listening: free for the next client.
    pub free: bool,
    /// The client's source (an IPv4 address or an IPv6 /64, the kernel's
    /// `auth::source_key`); `None` while the handshake is under way.
    pub source: Option<u128>,
    /// Queries waiting for answers, or answers not yet read.
    pub busy: bool,
    /// Last traffic, or when the slot stopped listening (ms).
    pub last_ms: u64,
}

/// Which connection to close so that a slot listens again (RFC 7766
/// §6.2.3: a server under resource pressure may close connections; clients
/// retry), or `None` while one still listens (docs/security-audit.md §5
/// item 14). One client must not lock everyone else out by holding every
/// slot, idle or with slow queries.
///
/// The source holding the most slots goes first (half-open connections
/// count together as one source: a SYN flood cuts itself); among its
/// connections an idle one before a busy one, then the one quiet longest.
pub fn evict(slots: &[Slot]) -> Option<usize> {
    if slots.is_empty() || slots.iter().any(|s| s.free) {
        return None;
    }
    let held = |src: Option<u128>| slots.iter().filter(|s| s.source == src).count();
    (0..slots.len()).max_by_key(|&i| {
        let s = &slots[i];
        (held(s.source), !s.busy, core::cmp::Reverse(s.last_ms))
    })
}

/// The router's own side of a TCP query to an upstream (one query, one
/// answer per connection: the retry of a truncated UDP answer).
#[derive(Debug, Default)]
pub struct Exchange {
    inbuf: Vec<u8>,
}

/// Why an upstream exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    /// A length below a DNS header's 12 bytes.
    BadLength,
}

impl Exchange {
    pub fn new() -> Self {
        Self::default()
    }

    /// `query` framed for the connection (`None` above 65535 bytes).
    pub fn frame(query: &[u8]) -> Option<Vec<u8>> {
        let len = u16::try_from(query.len()).ok()?;
        let mut f = Vec::with_capacity(query.len() + 2);
        f.extend_from_slice(&len.to_be_bytes());
        f.extend_from_slice(query);
        Some(f)
    }

    /// Received bytes in; the answer once it is whole (at most 2 + 65535
    /// bytes are ever buffered). Bytes after it are ignored.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, ExchangeError> {
        let room = (2 + usize::from(u16::MAX)).saturating_sub(self.inbuf.len());
        self.inbuf.extend_from_slice(&bytes[..bytes.len().min(room)]);
        if self.inbuf.len() < 2 {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes([self.inbuf[0], self.inbuf[1]]));
        if len < 12 {
            return Err(ExchangeError::BadLength);
        }
        if self.inbuf.len() < 2 + len {
            return Ok(None);
        }
        Ok(Some(self.inbuf[2..2 + len].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn slot(source: Option<u128>, busy: bool, last_ms: u64) -> Slot {
        Slot { free: false, source, busy, last_ms }
    }

    #[test]
    fn nothing_is_evicted_while_a_slot_listens() {
        let mut slots = vec![slot(Some(1), false, 0); 7];
        slots.push(Slot { free: true, source: None, busy: false, last_ms: 0 });
        assert_eq!(evict(&slots), None);
        assert_eq!(evict(&[]), None);
    }

    #[test]
    fn the_source_holding_most_slots_goes_first() {
        // Source 9 holds 3 (busy and recent), the others 1 each (idle, old).
        let slots = [
            slot(Some(1), false, 10),
            slot(Some(9), true, 500),
            slot(Some(9), true, 400),
            slot(Some(2), false, 20),
            slot(Some(9), true, 450),
        ];
        assert_eq!(evict(&slots), Some(2), "source 9's quietest");
    }

    #[test]
    fn idle_before_busy_then_the_longest_quiet() {
        let slots = [slot(Some(1), true, 10), slot(Some(2), false, 300), slot(Some(3), false, 200), slot(Some(4), true, 5)];
        assert_eq!(evict(&slots), Some(2));
        let busy = [slot(Some(1), true, 10), slot(Some(4), true, 5)];
        assert_eq!(evict(&busy), Some(1), "all busy: one still goes");
    }

    #[test]
    fn half_open_connections_count_as_one_source() {
        // A SYN flood from many addresses: every half-open slot is one group.
        let slots = [slot(None, false, 50), slot(Some(1), false, 1), slot(None, false, 40), slot(None, false, 60)];
        assert_eq!(evict(&slots), Some(2));
    }

    /// One client keeps reconnecting as slots free: another client that
    /// connects in between keeps its slot while the flooder holds more.
    #[test]
    fn a_flooding_source_cannot_hold_every_slot() {
        let mut slots = vec![slot(Some(9), false, 0); 8];
        for t in 1..1000u64 {
            if let Some(i) = evict(&slots) {
                slots[i] = Slot { free: true, source: None, busy: false, last_ms: t };
            }
            let free = slots.iter().position(|s| s.free).unwrap();
            // Every 100 ms the owner (source 1) asks; otherwise the flooder.
            let src = if t % 100 == 0 { 1 } else { 9 };
            slots[free] = slot(Some(src), src == 1, t);
        }
        // The owner connected 9 times: its connections stay until it holds
        // as many as the flooder (then its busy ones lose the tie).
        assert_eq!(slots.iter().filter(|s| s.source == Some(1)).count(), 4, "the owner holds 4 of 8 slots");
    }

    #[test]
    fn exchange_frames_and_reassembles() {
        let q = vec![7u8; 40];
        let f = Exchange::frame(&q).unwrap();
        assert_eq!(&f[..2], &[0, 40]);
        assert_eq!(&f[2..], &q[..]);
        assert!(Exchange::frame(&vec![0u8; 70_000]).is_none());
        // An answer split across reads, then trailing bytes ignored.
        let a = vec![9u8; 3000];
        let mut stream = Exchange::frame(&a).unwrap();
        stream.extend_from_slice(&[1, 2, 3]);
        let mut x = Exchange::new();
        assert_eq!(x.push(&stream[..1]), Ok(None));
        assert_eq!(x.push(&stream[1..1500]), Ok(None));
        assert_eq!(x.push(&stream[1500..]), Ok(Some(a)));
        // A length too small for a DNS header.
        let mut y = Exchange::new();
        assert_eq!(y.push(&[0, 5, 1, 2, 3, 4, 5]), Err(ExchangeError::BadLength));
        // The largest message fits whole.
        let big = vec![1u8; 65_535];
        let mut z = Exchange::new();
        assert_eq!(z.push(&Exchange::frame(&big).unwrap()), Ok(Some(big)));
    }

    fn framed(msg: &[u8]) -> Vec<u8> {
        let mut f = (msg.len() as u16).to_be_bytes().to_vec();
        f.extend_from_slice(msg);
        f
    }

    #[test]
    fn queries_split_and_pipelined() {
        let (a, b) = (vec![1u8; 20], vec![2u8; 30]);
        let mut stream = framed(&a);
        stream.extend(framed(&b));
        let mut f = Framing::new();
        let mut got = Vec::new();
        for byte in &stream {
            got.extend(f.push(core::slice::from_ref(byte)).unwrap());
        }
        assert_eq!(got, [a, b]);
        assert_eq!(f.outstanding(), 2);
        f.answer(&[9; 40]).unwrap();
        assert_eq!(f.pending_out(), &framed(&[9; 40])[..]);
        f.consume_out(10);
        assert_eq!(f.pending_out().len(), 32);
        f.consume_out(1000);
        assert!(f.pending_out().is_empty());
        assert!(!f.idle(), "one still outstanding");
        f.answer(&[8; 12]).unwrap();
        f.consume_out(14);
        assert!(f.idle());
    }

    #[test]
    fn bad_lengths_abort() {
        for len in [0u16, 11, MAX_QUERY as u16 + 1, u16::MAX] {
            let mut f = Framing::new();
            assert_eq!(f.push(&len.to_be_bytes()), Err(Abort::BadLength), "{len}");
            assert_eq!(f.buffered(), 0);
        }
        let mut f = Framing::new();
        assert_eq!(f.push(&framed(&[0; MAX_QUERY])).unwrap().len(), 1, "MAX_QUERY itself is fine");
    }

    #[test]
    fn at_most_max_outstanding_then_reading_pauses() {
        let mut f = Framing::new();
        let one = framed(&[0; 12]);
        let stream: Vec<u8> = (0..MAX_OUTSTANDING + 3).flat_map(|_| one.clone()).collect();
        assert_eq!(f.push(&stream).unwrap().len(), usize::from(MAX_OUTSTANDING));
        assert!(!f.wants_input());
        // Each answer makes room for one more buffered query.
        f.answer(&[1; 12]).unwrap();
        assert_eq!(f.push(&[]).unwrap().len(), 1);
        assert_eq!(f.outstanding(), MAX_OUTSTANDING);
        for _ in 0..3 {
            f.answer(&[1; 12]).unwrap();
        }
        assert_eq!(f.push(&[]).unwrap().len(), 2, "the last two");
        assert!(f.wants_input());
    }

    #[test]
    fn a_client_that_does_not_read_is_aborted() {
        let mut f = Framing::new();
        f.push(&framed(&[0; 12])).unwrap();
        let big = vec![0u8; 60_000];
        f.answer(&big).unwrap();
        f.push(&framed(&[0; 12])).unwrap();
        f.answer(&big).unwrap();
        f.push(&framed(&[0; 12])).unwrap();
        assert_eq!(f.answer(&big), Err(Abort::TooMuchOut));
        assert_eq!(f.buffered(), 0);
        // Too big to frame: dropped, not queued.
        let mut f = Framing::new();
        f.push(&framed(&[0; 12])).unwrap();
        f.answer(&vec![0; 70_000]).unwrap();
        assert!(f.idle());
    }
}
