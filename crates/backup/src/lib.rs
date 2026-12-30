//! The router's full backup (docs/backup.md): one readable TOML file with
//! everything a replacement router needs, whatever its board or CPU:
//!
//! ```toml
//! [backup]
//! format = 1
//! build = "8812be5"                  # who wrote it, for the preview only
//! arch = "x86_64"
//! created = "2026-12-15T10:00:00Z"   # absent: the clock was not set
//! wan_prefix = "2001:db8:910::/60"   # the last delegated IPv6 prefix
//!
//! [[lease]]
//! network = "lan"
//! mac = "52:54:00:00:00:10"
//! ip = "192.168.1.100"
//! hostname = "laptop"
//! secs = 86400                       # only when given for longer than the config says now
//!
//! [[unifi_device]]                   # a UniFi device of ours and its key
//! mac = "02:00:00:00:00:08"
//! key = "000102030405060708090a0b0c0d0e0f"
//! confirmed = true
//!
//! [config]                           # config.toml, secrets included
//! version = 2
//! ```
//!
//! Not in it: kernels (another CPU), logs, blocklist sets (downloaded
//! again) and the RTC's mark (it speaks of the old board's clock).
//!
//! The config goes through [`config::parse`] like any other; a lease is
//! checked here for shape, and by the DHCP server against the config when
//! it is restored ([`proto_dhcp::v4::server::Server::restore`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use config::{Config, Mac};
use core::net::{Ipv4Addr, Ipv6Addr};
use proto_dhcp::v4::persist::{MAX_LEASES, MAX_NETWORKS, Network, Saved, kept};
use proto_dhcp::v4::server::{self, Server, StaticLease, sanitize_hostname};
use serde::{Deserialize, Serialize};
use unifi_control::{MAX_DEVICES, Saved as Unifi};
use unifi_proto::Key;

/// The file's format. A newer one is refused.
pub const FORMAT: u32 = 1;
/// The largest file read: a full config and [`MAX_LEASES`] leases.
pub const MAX_LEN: usize = 1024 * 1024;

const HEADER: &str = "# leatos full backup (docs/backup.md). Keep it private: it holds the\n\
                      # passwords and keys of the configuration.\n\n";

/// What a backup holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Backup {
    pub build: String,
    pub arch: String,
    /// UTC, as text; only shown.
    pub created: Option<String>,
    /// The WAN's last delegated IPv6 prefix: asked for again.
    pub wan_prefix: Option<(Ipv6Addr, u8)>,
    pub leases: Vec<Network>,
    /// The keys of the UniFi devices: without them each must be reset by hand.
    pub unifi: Vec<Unifi>,
    /// With its secrets.
    pub config: Config,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    TooLarge { len: usize },
    /// No `[backup]` section: some other file (a `config.toml`).
    NotABackup,
    NewerFormat(u32),
    Syntax(String),
    /// Entry `index` of the `[[lease]]` list, or a limit.
    Lease { index: usize, msg: &'static str },
    /// Entry `index` of the `[[unifi_device]]` list.
    Unifi { index: usize, msg: &'static str },
    Config(config::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::TooLarge { len } => write!(f, "{len} bytes, a backup has at most {MAX_LEN}"),
            Error::NotABackup => {
                f.write_str("not a full backup (no [backup] section); a config.toml is imported instead")
            }
            Error::NewerFormat(v) => {
                write!(f, "backup format {v} is newer than this LeatOS reads ({FORMAT}): upgrade it first")
            }
            Error::Syntax(e) => f.write_str(e),
            Error::Lease { index, msg } => write!(f, "lease[{index}]: {msg}"),
            Error::Unifi { index, msg } => write!(f, "unifi_device[{index}]: {msg}"),
            Error::Config(e) => write!(f, "config: {e}"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    format: u32,
    #[serde(default)]
    build: String,
    #[serde(default)]
    arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wan_prefix: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    network: String,
    mac: Mac,
    ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    /// [`Saved::secs`]. A LeatOS before 2026-12-30 refuses it: only written
    /// when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secs: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnifiDevice {
    mac: Mac,
    key: String,
    /// It has used the key.
    #[serde(default)]
    confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_key: Option<String>,
    /// Taken over, not configured by this router yet.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    foreign: bool,
}

#[derive(Serialize)]
struct Writer<'a> {
    backup: Meta,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    lease: Vec<Lease>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unifi_device: Vec<UnifiDevice>,
    config: &'a Config,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reader {
    backup: Meta,
    #[serde(default)]
    lease: Vec<Lease>,
    #[serde(default)]
    unifi_device: Vec<UnifiDevice>,
    config: toml::Table,
}

/// Only the format, so a newer file is named as such and not as a typo.
#[derive(Deserialize)]
struct Probe {
    backup: Option<ProbeMeta>,
}
#[derive(Deserialize)]
struct ProbeMeta {
    format: u32,
}

/// An address a device can have.
fn is_device(mac: Mac) -> bool {
    !mac.is_multicast() && !mac.is_zero()
}

fn prefix(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (a, l) = s.split_once('/')?;
    let l: u8 = l.parse().ok().filter(|l| (1..=64).contains(l))?;
    Some((a.parse().ok()?, l))
}

impl Backup {
    /// The file. Only what [`Self::parse`] takes: no lease of an address no
    /// device has, and at most [`MAX_LEASES`] ([`kept`]).
    pub fn to_toml(&self) -> String {
        let mut leases = self.leases.clone();
        for n in &mut leases {
            n.leases.retain(|l| is_device(Mac(l.mac)));
        }
        let keep = kept(&leases);
        let w = Writer {
            backup: Meta {
                format: FORMAT,
                build: self.build.clone(),
                arch: self.arch.clone(),
                created: self.created.clone(),
                wan_prefix: self.wan_prefix.map(|(a, l)| format!("{a}/{l}")),
            },
            lease: leases
                .iter()
                .zip(keep)
                .flat_map(|(n, keep)| {
                    n.leases.iter().take(keep).map(|l| Lease {
                        network: n.name.clone(),
                        mac: Mac(l.mac),
                        ip: l.ip,
                        hostname: l.hostname.clone(),
                        secs: l.secs,
                    })
                })
                .collect(),
            unifi_device: self
                .unifi
                .iter()
                .map(|d| UnifiDevice {
                    mac: Mac(d.mac),
                    key: d.key.to_hex(),
                    confirmed: d.confirmed,
                    old_key: d.old_key.map(|k| k.to_hex()),
                    foreign: d.foreign,
                })
                .collect(),
            config: &self.config,
        };
        // As `Config::to_toml`: only types TOML cannot express fail.
        let mut out = String::from(HEADER);
        out.push_str(&toml::to_string(&w).unwrap_or_default());
        out
    }

    /// A checked backup. Networks appear in the order of their first lease.
    pub fn parse(text: &str) -> Result<Backup, Error> {
        if text.len() > MAX_LEN {
            return Err(Error::TooLarge { len: text.len() });
        }
        let syntax = |e: toml::de::Error| Error::Syntax(config::toml_message(text, &e));
        match toml::from_str::<Probe>(text).map_err(syntax)?.backup {
            None => return Err(Error::NotABackup),
            Some(p) if p.format > FORMAT => return Err(Error::NewerFormat(p.format)),
            Some(_) => {}
        }
        let r: Reader = toml::from_str(text).map_err(syntax)?;
        let wan_prefix = match r.backup.wan_prefix.as_deref() {
            None => None,
            Some(s) => Some(
                prefix(s).ok_or_else(|| Error::Syntax(format!("backup.wan_prefix: \"{s}\" is not an IPv6 prefix")))?,
            ),
        };
        let mut leases: Vec<Network> = Vec::new();
        for (index, l) in r.lease.into_iter().enumerate() {
            let bad = |msg| Err(Error::Lease { index, msg });
            if index >= MAX_LEASES {
                return bad("too many leases");
            }
            if l.network.is_empty() || l.network.len() > 63 {
                return bad("network: 1 to 63 characters");
            }
            // The DHCP server gave such leases until 2026-12-30: not worth
            // the rest of the file.
            if !is_device(l.mac) {
                continue;
            }
            // As the server keeps names: nothing else reaches the DNS zone.
            let hostname = l.hostname.as_deref().and_then(sanitize_hostname);
            let saved = Saved { mac: l.mac.0, ip: l.ip, hostname, secs: l.secs };
            match leases.iter().position(|n| n.name == l.network) {
                Some(i) => leases[i].leases.push(saved),
                None if leases.len() >= MAX_NETWORKS => return bad("too many networks"),
                None => leases.push(Network { name: l.network, leases: Vec::from([saved]) }),
            }
        }
        let mut unifi: Vec<Unifi> = Vec::new();
        for (index, d) in r.unifi_device.into_iter().enumerate() {
            let bad = |msg| Err(Error::Unifi { index, msg });
            if index >= MAX_DEVICES {
                return bad("too many devices");
            }
            let old_key = d.old_key.as_deref().map(Key::from_hex);
            let (Some(key), false) = (Key::from_hex(&d.key), old_key == Some(None)) else {
                return bad("key: 32 hex digits");
            };
            let new = Unifi { mac: d.mac.0, key, confirmed: d.confirmed, old_key: old_key.flatten(), foreign: d.foreign };
            if !new.valid() || unifi.iter().any(|o| o.mac == new.mac) {
                return bad("not a device's address, the factory key, or listed twice");
            }
            unifi.push(new);
        }
        // The config's own parser: versions, unknown fields, every check.
        let text = toml::to_string(&r.config).map_err(|e| Error::Syntax(e.to_string()))?;
        let config = config::parse(&text).map_err(Error::Config)?;
        Ok(Backup {
            build: r.backup.build,
            arch: r.backup.arch,
            created: r.backup.created,
            wan_prefix,
            leases,
            unifi,
            config,
        })
    }

    pub fn lease_count(&self) -> usize {
        self.leases.iter().map(|n| n.leases.len()).sum()
    }

    /// How many leases the backup's own config still allows (its networks,
    /// pools and reservations): what a restore brings back, by the same
    /// code that does it at boot.
    pub fn fitting(&self) -> usize {
        self.leases
            .iter()
            .filter_map(|saved| {
                let n = self.config.network(&saved.name).filter(|n| n.dhcp.enabled)?;
                let mut s = Server::new(server::Config {
                    server_ip: n.ipv4.addr,
                    netmask: n.ipv4.netmask(),
                    router: None,
                    dns: Vec::new(),
                    ntp: Vec::new(),
                    domain: None,
                    range: n.dhcp_range(),
                    lease_secs: n.dhcp.lease_secs,
                    statics: n
                        .dhcp
                        .statics
                        .iter()
                        .map(|s| StaticLease { mac: s.mac.0, ip: s.ip, hostname: s.hostname.clone() })
                        .collect(),
                    routes: Vec::new(),
                });
                Some(s.restore(0, &saved.leases).len())
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    fn sample() -> Backup {
        let toml = format!(
            "version = 2\n[wan]\nmode = \"pppoe\"\n[wan.pppoe]\nusername = \"u\"\npassword = \"isp-secret\"\n\
             [[network]]\nname = \"lan\"\nipv4 = \"10.40.0.1/24\"\n[[network]]\nname = \"iot\"\nvlan = 2\nipv4 = \"10.41.0.1/24\"\n\
             [wireguard]\nprivate_key = \"{KEY}\"\naddress = \"10.99.0.1/24\"\n"
        );
        let lease = |n: u8, h: Option<&str>| Saved {
            mac: [0x52, 0x54, 0, 0, 0, n],
            ip: Ipv4Addr::new(10, 40, 0, 100 + n),
            hostname: h.map(String::from), secs: None
        };
        Backup {
            build: "abc1234".into(),
            arch: "x86_64".into(),
            created: Some("2026-12-15T10:00:00Z".into()),
            wan_prefix: Some(("2001:db8:910::".parse().unwrap(), 60)),
            leases: vec![
                Network { name: "lan".into(), leases: vec![lease(1, Some("laptop")), lease(2, None)] },
                Network { name: "iot".into(), leases: vec![lease(3, Some("boiler"))] },
            ],
            unifi: vec![
                Unifi { mac: [2, 0, 0, 0, 0, 8], key: Key::new([7; 16]), confirmed: true, old_key: None, foreign: true },
                Unifi { mac: [2, 0, 0, 0, 0, 9], key: Key::new([8; 16]), confirmed: false, old_key: Some(Key::new([9; 16])), foreign: false },
            ],
            config: config::parse(&toml).unwrap(),
        }
    }

    #[test]
    fn round_trip_with_secrets() {
        let b = sample();
        let text = b.to_toml();
        assert!(text.contains(KEY) && text.contains("isp-secret"), "{text}");
        let back = Backup::parse(&text).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.lease_count(), 3);
        assert_eq!(back.to_toml(), text);
    }

    #[test]
    fn nothing_optional() {
        let b = Backup {
            build: String::new(),
            arch: String::new(),
            created: None,
            wan_prefix: None,
            leases: vec![],
            unifi: vec![],
            config: Config::default(),
        };
        assert_eq!(Backup::parse(&b.to_toml()).unwrap(), b);
    }

    #[test]
    fn other_files_are_named() {
        assert_eq!(Backup::parse("version = 2\n"), Err(Error::NotABackup));
        let newer = "surprise = 1\n[backup]\nformat = 2\nnew = true\n";
        assert_eq!(Backup::parse(newer), Err(Error::NewerFormat(2)));
        assert!(matches!(Backup::parse("[backup]\nformat = 1\n"), Err(Error::Syntax(_))), "no config");
        assert!(matches!(Backup::parse("not toml"), Err(Error::Syntax(_))));
        let long = " ".repeat(MAX_LEN + 1);
        assert_eq!(Backup::parse(&long), Err(Error::TooLarge { len: MAX_LEN + 1 }));
    }

    #[test]
    fn the_config_is_checked_as_any_other() {
        let text = sample().to_toml();
        let bad = text.replace("10.41.0.1/24", "10.40.0.9/24");
        assert!(matches!(Backup::parse(&bad), Err(Error::Config(config::Error::Invalid(_)))));
        let newer = text.replace("[config]\nversion = 2", "[config]\nversion = 3");
        assert_ne!(newer, text);
        assert!(matches!(Backup::parse(&newer), Err(Error::Config(config::Error::NewerVersion(3)))));
    }

    #[test]
    fn leases_are_checked() {
        let text = sample().to_toml();
        let with = |from: &str, to: &str| {
            let t = text.replace(from, to);
            assert_ne!(t, text);
            Backup::parse(&t)
        };
        assert!(matches!(with("\"iot\"\nmac", "\"\"\nmac"), Err(Error::Lease { index: 2, .. })));
        assert!(matches!(with("10.40.0.101", "10.40.0.999"), Err(Error::Syntax(_))));
        assert!(matches!(with("2001:db8:910::/60", "2001:db8:910::"), Err(Error::Syntax(_))));
        // A name is reduced to what the DHCP server would have kept.
        let b = with("\"laptop\"", "\"My_Laptop.evil.example\"").unwrap();
        assert_eq!(b.leases[0].leases[0].hostname.as_deref(), Some("mylaptop"));
    }

    #[test]
    fn a_syntax_error_does_not_quote_the_file() {
        // The message goes to the log: no secrets of a file edited by hand.
        let text = sample().to_toml();
        for (from, to) in [
            ("password = \"isp-secret\"", "password = \"isp-secret\"2\""),
            ("password = \"isp-secret\"", "password = isp-secret"),
            ("password = \"isp-secret\"", "password = \"isp-secret"),
        ] {
            let bad = text.replace(from, to);
            assert_ne!(bad, text);
            let msg = Backup::parse(&bad).unwrap_err().to_string();
            assert!(!msg.contains("secret"), "{to}: {msg}");
            assert!(msg.contains("line "), "it says where: {msg}");
        }
        // A key, and a number where text belongs.
        let key = "07".repeat(16);
        for to in [format!("key = \"{key}\"x"), String::from("key = 987654321")] {
            let bad = text.replace(&format!("key = \"{key}\""), &to);
            assert_ne!(bad, text);
            let msg = Backup::parse(&bad).unwrap_err().to_string();
            assert!(!msg.contains(&key) && !msg.contains("987654321"), "{msg}");
        }
    }

    #[test]
    fn an_odd_lease_does_not_cost_the_backup() {
        let mut b = sample();
        let good = b.clone();
        for mac in [[1, 0, 0, 0, 0, 5], [0; 6], [0xff; 6]] {
            let l = Saved { mac, ip: Ipv4Addr::new(10, 40, 0, 200), hostname: None, secs: None };
            b.leases[0].leases.insert(0, l);
        }
        // Not written.
        assert_eq!(b.to_toml(), good.to_toml());
        // One in a file from before is left out.
        let old = good.to_toml().replace("52:54:00:00:00:02", "01:00:00:00:00:05");
        let mut want = good.clone();
        want.leases[0].leases.remove(1);
        assert_eq!(Backup::parse(&old).unwrap(), want);
    }

    #[test]
    fn too_many_leases_are_cut_when_written() {
        let mut b = sample();
        let net = |name: &str, third: u8, n: usize| Network {
            name: name.into(),
            leases: (0..n as u32)
                .map(|i| Saved { mac: [2, third, 0, 0, (i >> 8) as u8, i as u8], ip: Ipv4Addr::from(0x0a28_0000 + i), hostname: None, secs: None })
                .collect(),
        };
        b.leases = vec![net("lan", 1, 4090), net("iot", 2, 50)];
        let back = Backup::parse(&b.to_toml()).expect("what was exported can be restored");
        assert_eq!(back.lease_count(), MAX_LEASES);
        assert_eq!(back.leases[1].leases.len(), 50, "the small network keeps its leases");
    }

    #[test]
    fn a_longer_lease_time_is_kept() {
        let mut b = sample();
        assert!(!b.to_toml().contains("\nsecs ="), "an older LeatOS reads a backup without one");
        b.leases[0].leases[1].secs = Some(86_400);
        let text = b.to_toml();
        assert!(text.contains("\nsecs = 86400\n"), "{text}");
        assert_eq!(Backup::parse(&text).unwrap(), b);
    }

    #[test]
    fn unifi_devices_are_checked() {
        let text = sample().to_toml();
        let with = |from: &str, to: &str| {
            let t = text.replace(from, to);
            assert_ne!(t, text);
            Backup::parse(&t)
        };
        let bad = |r| assert!(matches!(r, Err(Error::Unifi { index: 1, .. })), "{r:?}");
        bad(with("02:00:00:00:00:09", "02:00:00:00:00:08"));
        bad(with("02:00:00:00:00:09", "ff:ff:ff:ff:ff:ff"));
        bad(with(&"08".repeat(16), &Key::FACTORY.to_hex()));
        bad(with(&"08".repeat(16), "08"));
        bad(with(&"09".repeat(16), "xyz"));
        // A backup from before there were any.
        let mut old = sample();
        old.unifi.clear();
        assert!(!old.to_toml().contains("unifi_device"));
    }

    #[test]
    fn only_leases_the_config_allows_count_as_fitting() {
        let mut b = sample();
        assert_eq!(b.fitting(), 2, "iot's lease is outside its subnet");
        b.leases[1].leases[0].ip = Ipv4Addr::new(10, 41, 0, 150);
        assert_eq!(b.fitting(), 3);
        // A network the config does not have.
        b.leases[0].name = "gone".into();
        assert_eq!(b.fitting(), 1);
    }

    #[test]
    fn the_largest_lease_list_fits() {
        let mut b = sample();
        b.leases = vec![Network {
            name: "n".repeat(63),
            leases: (0..MAX_LEASES as u32)
                .map(|i| Saved {
                    mac: [2, 0, 0, 0, (i >> 8) as u8, i as u8],
                    ip: Ipv4Addr::from(0x0a28_0000 + i),
                    hostname: Some("h".repeat(63)), secs: None
                })
                .collect(),
        }];
        let text = b.to_toml();
        assert!(text.len() + config::MAX_LEN <= MAX_LEN, "{}", text.len());
        assert_eq!(Backup::parse(&text).unwrap(), b);
    }
}
