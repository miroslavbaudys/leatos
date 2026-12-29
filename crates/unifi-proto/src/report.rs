//! What a device reports: itself, its ports and the hosts seen on them; an
//! access point its radios, its Wi-Fi networks and their clients.
//! Only what the router uses is kept; the rest (statistics of the firmware,
//! mostly) is skipped. Every field may be missing.

use alloc::string::String;
use alloc::vec::Vec;
use serde::de::{IgnoredAny, MapAccess};

use crate::lax::{List, Object, Record, Scalar};
use crate::{Error, Mac, parse_mac};

/// Most ports kept (the largest UniFi switches have 54).
pub const MAX_PORTS: usize = 64;
/// Most hosts kept per port.
pub const MAX_HOSTS: usize = 256;
/// Most neighbors kept.
pub const MAX_NEIGHBORS: usize = 64;
/// Most radios and Wi-Fi networks kept (one per name and radio), and clients per network.
pub const MAX_RADIOS: usize = 4;
pub const MAX_WIFIS: usize = 16;
pub const MAX_CLIENTS: usize = 128;
/// Networks of others a radio heard, and channels it measured.
pub const MAX_HEARD: usize = 64;
pub const MAX_CHANNELS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub mac: Mac,
    /// The model code (`USC8`): what a profile goes by.
    pub model: String,
    /// The model's name (`USC-8`).
    pub model_display: String,
    /// Firmware, `7.6.11.17272`.
    pub version: String,
    pub hostname: String,
    pub ip: String,
    /// The configuration it runs, as sent to it ([`crate::MgmtCfg`]).
    pub cfgversion: String,
    /// Factory state: not adopted by anyone.
    pub factory: bool,
    pub uptime_secs: u64,
    pub inform_url: String,
    pub ports: Vec<Port>,
    /// What is plugged into its ports, by LLDP.
    pub neighbors: Vec<Neighbor>,
    /// Of an access point, the interface it reaches the router through:
    /// `eth0` by cable.
    pub uplink: String,
    /// It blinks, to be found; `None`: not said.
    pub locating: Option<bool>,
    pub overheating: bool,
    /// Of a switch: the priority of the root (not its own: a USC-8 set to 8192
    /// says its root's 4096), and which switch that is now; `None`: not said (one without a spanning tree).
    pub stp_priority: Option<u16>,
    pub stp_root: Option<Mac>,
    /// How busy it is; `None`: not said, as in a report about an event.
    pub load: Option<Load>,
    /// Its memory, bytes; 0: not said.
    pub memory: u64,
    /// Of an access point; none in the short reports it sends about an event.
    pub radios: Vec<Radio>,
    pub wifis: Vec<Wifi>,
}

/// Percent of its processor and of its memory in use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    pub cpu: Option<u8>,
    pub memory: Option<u8>,
}

/// Its memory, bytes.
#[derive(Default)]
struct Memory(u64);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Radio {
    /// `wifi0`, ...
    pub name: String,
    /// `ng` = 2.4 GHz, `na` = 5 GHz, `6e` = 6 GHz.
    pub band: String,
    /// Of the built-in antenna, dBi.
    pub gain: u8,
    /// What it can send with, dBm.
    pub min_power: u8,
    pub max_power: u8,
    pub air: Air,
    /// Wi-Fi networks it heard, on its own channel or in a scan.
    pub heard: Vec<Heard>,
    /// How busy each channel was when it measured them; some models only.
    pub measured: Vec<Measured>,
    /// So long ago.
    pub measured_secs: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    pub ssid: String,
    pub bssid: Mac,
    /// The one its beacons are on.
    pub channel: u16,
    /// MHz.
    pub width: u16,
    /// dBm.
    pub signal: i32,
    /// Since then.
    pub age_secs: u32,
}

/// A channel of `width` MHz from `channel` on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Measured {
    pub channel: u16,
    pub width: u16,
    /// Percent.
    pub busy: u8,
}

/// How busy a radio's channel is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Air {
    /// By anyone, in percent.
    pub busy: u8,
    /// By others.
    pub others: u8,
}

/// One Wi-Fi network on one radio.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wifi {
    pub ssid: String,
    /// As [`Radio::band`].
    pub band: String,
    pub up: bool,
    pub channel: u16,
    /// MHz.
    pub width: u16,
    /// dBm.
    pub power: i32,
    /// `user`, `downlink`: for access points that hang on this one by radio,
    /// or `uplink`: this one hangs on another.
    pub usage: String,
    /// Of its radio interface; of an `uplink` that of the parent it hangs on.
    pub bssid: Mac,
    /// From its clients and to them, since some time in the past.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub clients: Vec<Client>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Client {
    pub mac: Mac,
    pub hostname: String,
    pub ip: String,
    /// dBm.
    pub signal: i32,
    /// To the client, kbit/s.
    pub tx_rate: u32,
    /// Since it was last heard.
    pub idle_secs: u32,
    /// Since it connected; `None`: not said.
    pub uptime_secs: Option<u32>,
    /// From it and to it, since it connected.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Port {
    /// 1 is the first port.
    pub idx: u8,
    pub name: String,
    pub up: bool,
    pub enabled: bool,
    /// Towards the router, as the device sees it.
    pub uplink: bool,
    /// Mbit/s, 0 without a link.
    pub speed: u32,
    pub full_duplex: bool,
    /// Since its start.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Damaged packets, both ways, since its start.
    pub errors: u64,
    /// How often the link was lost.
    pub link_downs: u32,
    /// The port can feed a device.
    pub poe: bool,
    /// `auto`, `off`, ...
    pub poe_mode: String,
    /// It feeds one now, with so many milliwatts.
    pub poe_good: bool,
    pub poe_mw: u32,
    /// `forwarding`, `discarding`, ...
    pub stp_state: String,
    pub hosts: Vec<Host>,
}

impl Port {
    /// It has a link, but the spanning tree does not use it.
    pub fn blocked(&self) -> bool {
        self.up && ["discarding", "blocking"].contains(&self.stp_state.as_str())
    }
}

/// A device right at a port, not one behind it: it said so by LLDP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Neighbor {
    /// As [`Port::idx`].
    pub port: u8,
    /// Zero: it named itself by something else.
    pub mac: Mac,
}

/// A host seen on a port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Host {
    pub mac: Mac,
    pub vlan: u16,
    pub ip: String,
    /// Seconds since it was last seen.
    pub age_secs: u32,
}

impl Report {
    /// Reads the JSON of a packet from `mac` ([`crate::Packet::mac`]); a
    /// report that names another device is refused.
    pub fn parse(json: &[u8], mac: Mac) -> Result<Report, Error> {
        let Object(Some(r)) = serde_json::from_slice::<Object<Report>>(json).map_err(|_| Error::Malformed)? else {
            return Err(Error::Malformed);
        };
        if r.mac != mac { Err(Error::Malformed) } else { Ok(r) }
    }
}

fn mac<'de, A: MapAccess<'de>>(m: &mut A) -> Result<Mac, A::Error> {
    Ok(parse_mac(&m.next_value::<Scalar>()?.text()).unwrap_or_default())
}

/// `3.52` (watts) in thousandths; 0 for anything else.
fn milli(s: &str) -> u32 {
    let (whole, part) = s.split_once('.').unwrap_or((s, ""));
    if part.len() > 6 || !part.bytes().all(|c| c.is_ascii_digit()) {
        return 0;
    }
    let part = part.bytes().chain(*b"000").take(3).fold(0, |n, c| n * 10 + u32::from(c - b'0'));
    whole.parse::<u32>().ok().and_then(|w| w.checked_mul(1000)?.checked_add(part)).unwrap_or(0)
}

/// `15.5` (percent), rounded; `None` for anything that is none.
fn percent(s: &str) -> Option<u8> {
    let n = milli(s).saturating_add(500) / 1000;
    (s.starts_with(|c: char| c.is_ascii_digit()) && n <= 100).then_some(n as u8)
}

impl Record for Load {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "cpu" => self.cpu = percent(&m.next_value::<Scalar>()?.text()),
            "mem" => self.memory = percent(&m.next_value::<Scalar>()?.text()),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Memory {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "mem_total" => self.0 = m.next_value::<Scalar>()?.u64(),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Report {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "mac" => self.mac = mac(m)?,
            "model" => self.model = m.next_value::<Scalar>()?.text(),
            "model_display" => self.model_display = m.next_value::<Scalar>()?.text(),
            "version" => self.version = m.next_value::<Scalar>()?.text(),
            "hostname" => self.hostname = m.next_value::<Scalar>()?.text(),
            "ip" => self.ip = m.next_value::<Scalar>()?.text(),
            "cfgversion" => self.cfgversion = m.next_value::<Scalar>()?.text(),
            "default" => self.factory = m.next_value::<Scalar>()?.bool(),
            "uptime" => self.uptime_secs = m.next_value::<Scalar>()?.u64(),
            "inform_url" => self.inform_url = m.next_value::<Scalar>()?.text(),
            "port_table" => self.ports = m.next_value::<List<Port, MAX_PORTS>>()?.0,
            "lldp_table" => self.neighbors = m.next_value::<List<Neighbor, MAX_NEIGHBORS>>()?.0,
            "uplink" => self.uplink = m.next_value::<Scalar>()?.text(),
            "stp_priority" => self.stp_priority = m.next_value::<Scalar>()?.text().parse().ok(),
            "root_switch" => self.stp_root = Some(mac(m)?).filter(|m| *m != [0; 6]),
            "overheating" => self.overheating = m.next_value::<Scalar>()?.bool(),
            "system-stats" => self.load = m.next_value::<Object<Load>>()?.0,
            "sys_stats" => self.memory = m.next_value::<Object<Memory>>()?.0.unwrap_or_default().0,
            "locating" => self.locating = Some(m.next_value::<Scalar>()?.bool()),
            "radio_table" => self.radios = m.next_value::<List<Radio, MAX_RADIOS>>()?.0,
            "vap_table" => self.wifis = m.next_value::<List<Wifi, MAX_WIFIS>>()?.0,
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Port {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "port_idx" => self.idx = m.next_value::<Scalar>()?.num(),
            "name" => self.name = m.next_value::<Scalar>()?.text(),
            "up" => self.up = m.next_value::<Scalar>()?.bool(),
            "enable" => self.enabled = m.next_value::<Scalar>()?.bool(),
            "is_uplink" => self.uplink = m.next_value::<Scalar>()?.bool(),
            "speed" => self.speed = m.next_value::<Scalar>()?.num(),
            "full_duplex" => self.full_duplex = m.next_value::<Scalar>()?.bool(),
            "rx_bytes" => self.rx_bytes = m.next_value::<Scalar>()?.u64(),
            "tx_bytes" => self.tx_bytes = m.next_value::<Scalar>()?.u64(),
            "rx_errors" | "tx_errors" => self.errors = self.errors.saturating_add(m.next_value::<Scalar>()?.u64()),
            "link_down_count" => self.link_downs = m.next_value::<Scalar>()?.num(),
            "port_poe" => self.poe = m.next_value::<Scalar>()?.bool(),
            "poe_mode" => self.poe_mode = m.next_value::<Scalar>()?.text(),
            "poe_good" => self.poe_good = m.next_value::<Scalar>()?.bool(),
            "poe_power" => self.poe_mw = milli(&m.next_value::<Scalar>()?.text()),
            "stp_state" => self.stp_state = m.next_value::<Scalar>()?.text(),
            "mac_table" => self.hosts = m.next_value::<List<Host, MAX_HOSTS>>()?.0,
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Neighbor {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "local_port_idx" => self.port = m.next_value::<Scalar>()?.num(),
            "chassis_id" => self.mac = mac(m)?,
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Host {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "mac" => self.mac = mac(m)?,
            "vlan" => self.vlan = m.next_value::<Scalar>()?.num(),
            "ip" => self.ip = m.next_value::<Scalar>()?.text(),
            "age" => self.age_secs = m.next_value::<Scalar>()?.num(),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Radio {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "radio" => self.band = m.next_value::<Scalar>()?.text(),
            "name" => self.name = m.next_value::<Scalar>()?.text(),
            "builtin_ant_gain" => self.gain = m.next_value::<Scalar>()?.num(),
            "min_txpower" => self.min_power = m.next_value::<Scalar>()?.num(),
            "max_txpower" => self.max_power = m.next_value::<Scalar>()?.num(),
            "scan_table" => self.heard = m.next_value::<List<Heard, MAX_HEARD>>()?.0,
            "spectrum_table" => self.measured = m.next_value::<List<Measured, MAX_CHANNELS>>()?.0,
            "spectrum_table_time" => self.measured_secs = m.next_value::<Scalar>()?.num(),
            "athstats" => self.air = m.next_value::<Object<Air>>()?.0.unwrap_or_default(),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Air {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "cu_total" => self.busy = m.next_value::<Scalar>()?.num::<u8>().min(100),
            "cu_interf" => self.others = m.next_value::<Scalar>()?.num::<u8>().min(100),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Heard {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "essid" => self.ssid = m.next_value::<Scalar>()?.text(),
            "bssid" => self.bssid = mac(m)?,
            "channel" => self.channel = m.next_value::<Scalar>()?.num(),
            "bw" => self.width = m.next_value::<Scalar>()?.num(),
            "signal" => self.signal = m.next_value::<Scalar>()?.signed(),
            "age" => self.age_secs = m.next_value::<Scalar>()?.num(),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Measured {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "channel" => self.channel = m.next_value::<Scalar>()?.num(),
            "width" => self.width = m.next_value::<Scalar>()?.num(),
            "utilization" => self.busy = m.next_value::<Scalar>()?.num::<u8>().min(100),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Wifi {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "essid" => self.ssid = m.next_value::<Scalar>()?.text(),
            "radio" => self.band = m.next_value::<Scalar>()?.text(),
            "up" => self.up = m.next_value::<Scalar>()?.bool(),
            "channel" => self.channel = m.next_value::<Scalar>()?.num(),
            "bw" => self.width = m.next_value::<Scalar>()?.num(),
            "tx_power" => self.power = m.next_value::<Scalar>()?.signed(),
            "usage" => self.usage = m.next_value::<Scalar>()?.text(),
            "bssid" => self.bssid = mac(m)?,
            "rx_bytes" => self.rx_bytes = m.next_value::<Scalar>()?.u64(),
            "tx_bytes" => self.tx_bytes = m.next_value::<Scalar>()?.u64(),
            "sta_table" => self.clients = m.next_value::<List<Client, MAX_CLIENTS>>()?.0,
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

impl Record for Client {
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error> {
        match key {
            "mac" => self.mac = mac(m)?,
            "hostname" => self.hostname = m.next_value::<Scalar>()?.text(),
            "ip" => self.ip = m.next_value::<Scalar>()?.text(),
            "signal" => self.signal = m.next_value::<Scalar>()?.signed(),
            "tx_rate" => self.tx_rate = m.next_value::<Scalar>()?.num(),
            "uptime" => self.uptime_secs = m.next_value::<Scalar>()?.text().parse().ok(),
            "rx_bytes" => self.rx_bytes = m.next_value::<Scalar>()?.u64(),
            "tx_bytes" => self.tx_bytes = m.next_value::<Scalar>()?.u64(),
            "idletime" => self.idle_secs = m.next_value::<Scalar>()?.num(),
            _ => drop(m.next_value::<IgnoredAny>()?),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn percents() {
        for (s, p) in [("15.5", Some(16)), ("24.0", Some(24)), ("0", Some(0)), ("100.0", Some(100)), ("100.6", None), ("", None), ("-1", None), ("nan", None), ("4294967", None), ("4294967.295", None)] {
            assert_eq!(super::percent(s), p, "{s}");
        }
    }

    #[test]
    fn watts() {
        for (s, mw) in [("3.52", 3520), ("0.00", 0), ("12", 12_000), ("4.1239", 4123), ("", 0), ("-1", 0), ("1.x", 0), ("9999999.0", 0), ("1e3", 0)] {
            assert_eq!(super::milli(s), mw, "{s}");
        }
    }
}
