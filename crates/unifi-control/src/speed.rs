//! How much goes through a device now: its counters are bytes since some time
//! in the past, so a speed is the difference between two of its reports.
//!
//! Counters start anew when a client connects again or the device restarts:
//! one that went back says nothing until the report after it.

use alloc::collections::BTreeMap;
use alloc::string::String;
use unifi_proto::report::{Client, Wifi};
use unifi_proto::{Mac, Report};

/// Reports closer to each other than this are not compared: an access point
/// sends some at once, and its counters move in steps.
pub const MIN_MS: u64 = 5_000;
/// After a longer silence it starts anew; a speed older than this is not one
/// of now.
pub const MAX_MS: u64 = 35_000;

/// Bits per second, as the device sees it: received and sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    pub rx: u64,
    pub tx: u64,
}

/// What has counters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
    Port(u8),
    /// Interface, band, name.
    Wifi(Mac, String, String),
    /// Client, band, name of the network.
    Client(Mac, String, String),
}

impl Of {
    fn wifi(w: &Wifi) -> Of {
        Of::Wifi(w.bssid, w.band.clone(), w.ssid.clone())
    }

    fn client(w: &Wifi, c: &Client) -> Of {
        Of::Client(c.mac, w.band.clone(), w.ssid.clone())
    }
}

/// The speeds of one device.
#[derive(Clone, Debug, Default)]
pub struct Speeds {
    /// Bytes received and sent, and when that was.
    counts: BTreeMap<Of, (u64, u64)>,
    at_ms: u64,
    /// How long [`Self::rates`] were measured.
    gap_ms: u64,
    rates: BTreeMap<Of, Rate>,
}

impl Speeds {
    /// A report, as it came: one that names neither ports nor Wi-Fi (about an
    /// event) changes nothing.
    pub fn heard(&mut self, r: &Report, now_ms: u64) {
        let gap = now_ms.saturating_sub(self.at_ms);
        if (r.ports.is_empty() && r.wifis.is_empty()) || (!self.counts.is_empty() && gap < MIN_MS) {
            return;
        }
        let mut counts = BTreeMap::new();
        for p in &r.ports {
            counts.insert(Of::Port(p.idx), (p.rx_bytes, p.tx_bytes));
        }
        for w in &r.wifis {
            counts.insert(Of::wifi(w), (w.rx_bytes, w.tx_bytes));
            for c in &w.clients {
                counts.insert(Of::client(w, c), (c.rx_bytes, c.tx_bytes));
            }
        }
        self.rates.clear();
        if gap <= MAX_MS {
            let bps = |now: u64, was: u64| Some(now.checked_sub(was)?.saturating_mul(8000) / gap.max(1));
            for (of, now) in &counts {
                if let Some(was) = self.counts.get(of)
                    && let (Some(rx), Some(tx)) = (bps(now.0, was.0), bps(now.1, was.1))
                {
                    self.rates.insert(of.clone(), Rate { rx, tx });
                }
            }
        }
        (self.counts, self.at_ms, self.gap_ms) = (counts, now_ms, gap);
    }

    /// The report heard at `now_ms` gave new speeds, over so many ms.
    pub fn just(&self, now_ms: u64) -> Option<u64> {
        (self.at_ms == now_ms && !self.rates.is_empty()).then_some(self.gap_ms)
    }

    fn get(&self, of: &Of, now_ms: u64) -> Option<Rate> {
        self.rates.get(of).copied().filter(|_| now_ms.saturating_sub(self.at_ms) <= MAX_MS)
    }

    /// `None`: not known (yet).
    pub fn port(&self, idx: u8, now_ms: u64) -> Option<Rate> {
        self.get(&Of::Port(idx), now_ms)
    }

    pub fn wifi(&self, w: &Wifi, now_ms: u64) -> Option<Rate> {
        self.get(&Of::wifi(w), now_ms)
    }

    pub fn client(&self, w: &Wifi, c: &Client, now_ms: u64) -> Option<Rate> {
        self.get(&Of::client(w, c), now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use unifi_proto::report::Port;

    fn switch(rx_bytes: u64, tx_bytes: u64) -> Report {
        Report { ports: vec![Port { idx: 1, rx_bytes, tx_bytes, ..Port::default() }], ..Report::default() }
    }

    fn ap(band: &str, wifi: (u64, u64), clients: &[(u8, u64, u64)]) -> Report {
        let clients: Vec<Client> = clients.iter().map(|&(n, rx_bytes, tx_bytes)| Client { mac: [2, 0, 0, 0, 0, n], rx_bytes, tx_bytes, ..Client::default() }).collect();
        Report { wifis: vec![Wifi { ssid: "Home".into(), band: band.into(), rx_bytes: wifi.0, tx_bytes: wifi.1, clients, ..Wifi::default() }], ..Report::default() }
    }

    #[test]
    fn a_port() {
        let mut s = Speeds::default();
        s.heard(&switch(1_000_000, 50), 100_000);
        assert_eq!(s.port(1, 100_000), None, "one report is no speed");
        // 1.25 MB in 10 s are 1 Mbit/s.
        s.heard(&switch(2_250_000, 50), 110_000);
        assert_eq!(s.port(1, 110_000), Some(Rate { rx: 1_000_000, tx: 0 }));
        assert_eq!(s.port(2, 110_000), None);
        // By the time that really passed.
        s.heard(&switch(4_750_000, 50), 130_000);
        assert_eq!(s.port(1, 130_000), Some(Rate { rx: 1_000_000, tx: 0 }));
        assert_eq!(s.port(1, 130_000 + MAX_MS), Some(Rate { rx: 1_000_000, tx: 0 }));
        assert_eq!(s.port(1, 130_001 + MAX_MS), None, "silent since: not of now");
    }

    #[test]
    fn reports_that_say_nothing_new() {
        let mut s = Speeds::default();
        s.heard(&switch(0, 0), 100_000);
        s.heard(&switch(1_250_000, 0), 110_000);
        let was = s.port(1, 110_000);
        // About an event, and one right after another.
        s.heard(&Report::default(), 116_000);
        s.heard(&switch(1_250_000, 0), 110_000 + MIN_MS - 1);
        assert_eq!(s.port(1, 116_000), was);
        // Measured from the last one that counted.
        s.heard(&switch(2_500_000, 0), 120_000);
        assert_eq!(s.port(1, 120_000), was);
    }

    #[test]
    fn counters_that_start_anew() {
        let mut s = Speeds::default();
        s.heard(&switch(5_000_000, 9), 100_000);
        s.heard(&switch(100, 10), 110_000);
        assert_eq!(s.port(1, 110_000), None, "no huge speed, and none that is half known");
        s.heard(&switch(1_250_100, 10), 120_000);
        assert_eq!(s.port(1, 120_000), Some(Rate { rx: 1_000_000, tx: 0 }));
        // Away for long: what went through meanwhile is not the speed now.
        s.heard(&switch(u64::MAX, u64::MAX), 120_001 + MAX_MS);
        assert_eq!(s.port(1, 120_001 + MAX_MS), None);
        s.heard(&switch(0, 0), 200_000);
        s.heard(&switch(u64::MAX, 0), 205_000);
        assert!(s.port(1, 205_000).is_some(), "a device that lies breaks nothing");
    }

    #[test]
    fn wifi_and_clients() {
        let mut s = Speeds::default();
        s.heard(&ap("na", (0, 0), &[(1, 1000, 1000)]), 100_000);
        let r = ap("na", (1_250_000, 2_500_000), &[(1, 1000, 1_251_000), (2, 7_000_000, 0)]);
        s.heard(&r, 110_000);
        let w = &r.wifis[0];
        assert_eq!(s.wifi(w, 110_000), Some(Rate { rx: 1_000_000, tx: 2_000_000 }));
        assert_eq!(s.client(w, &w.clients[0], 110_000), Some(Rate { rx: 0, tx: 1_000_000 }));
        assert_eq!(s.client(w, &w.clients[1], 110_000), None, "new here: what it counted before is no speed");
        // On the other band: another connection, with counters of its own.
        let r = ap("ng", (9_000_000, 9_000_000), &[(1, 9_000_000, 9_000_000)]);
        s.heard(&r, 120_000);
        let w = &r.wifis[0];
        assert_eq!((s.wifi(w, 120_000), s.client(w, &w.clients[0], 120_000)), (None, None));
    }
}
