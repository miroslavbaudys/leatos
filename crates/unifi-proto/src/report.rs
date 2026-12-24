//! What a device reports: itself, its ports, and the hosts seen on them.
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
    pub rx_bytes: u64,
    pub tx_bytes: u64,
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

#[cfg(test)]
mod tests {
    #[test]
    fn watts() {
        for (s, mw) in [("3.52", 3520), ("0.00", 0), ("12", 12_000), ("4.1239", 4123), ("", 0), ("-1", 0), ("1.x", 0), ("9999999.0", 0), ("1e3", 0)] {
            assert_eq!(super::milli(s), mw, "{s}");
        }
    }
}
