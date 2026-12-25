//! What the router answers to a report.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{Map, Value};

use crate::{Key, Mac};
use crate::cfg::{Cfg, CfgError};

/// The answer to one report. One is due for every report: a device without
/// answers thinks its controller is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Nothing to do; the next report in so many seconds.
    Noop { interval_secs: u32 },
    /// New key or inform address, configuration untouched.
    Manage(MgmtCfg),
    /// The whole configuration of the device. It reports
    /// [`MgmtCfg::cfgversion`] once it runs it.
    Configure { mgmt: MgmtCfg, system: Cfg },
    /// Blink, to find the device; or stop.
    Locate(bool),
    /// Disconnect this Wi-Fi client; it connects again by itself, here or
    /// at another access point.
    Kick(Mac),
    /// Do not let a client connect any more, and again.
    Block(Mac),
    Unblock(Mac),
    Reboot,
    /// Back to factory state, key included.
    FactoryReset,
}

/// How the device talks to its controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MgmtCfg {
    /// Names the configuration, 16 hex digits ([`cfgversion`]).
    pub cfgversion: String,
    /// A new key; `None` keeps the one it has.
    pub key: Option<Key>,
    /// Where to report from now on, with an IP address: a device may not
    /// be able to resolve a name.
    pub inform_url: String,
    /// Switches: change what differs. Without it a USC-8 stops all its
    /// ports for about 40 s at every change.
    pub fast_apply: bool,
    /// Its status light.
    pub leds: bool,
}

/// A name for a configuration from 8 random bytes.
pub fn cfgversion(random: [u8; 8]) -> String {
    alloc::format!("{:016x}", u64::from_be_bytes(random))
}

impl MgmtCfg {
    pub fn to_text(&self) -> Result<String, CfgError> {
        let mut c = Cfg::new();
        let capability =
            if self.fast_apply { "notif,fastapply-bg,notif-assoc-stat" } else { "notif,notif-assoc-stat" };
        c.set("capability", capability)?;
        // Guests stay online while the router is away.
        c.set("selfrun_guest_mode", "pass")?;
        c.set("cfgversion", &self.cfgversion)?;
        c.set("led_enabled", if self.leds { "true" } else { "false" })?;
        if let Some(k) = &self.key {
            c.set("authkey", &k.to_hex())?;
        }
        c.set("inform_url", &self.inform_url)?;
        c.set("use_aes_gcm", "true")?;
        // No crash reports to Ubiquiti.
        c.set("report_crash", "false")?;
        Ok(c.to_text())
    }
}

impl Reply {
    /// The JSON for [`crate::Packet::answer`]. `now_ms`: Unix time. Fails
    /// if a value would break its line in the configuration.
    pub fn to_json(&self, now_ms: u64) -> Result<Vec<u8>, CfgError> {
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| drop(m.insert(k.to_string(), v));
        match self {
            Reply::Noop { interval_secs } => {
                put("_type", "noop".into());
                put("interval", (*interval_secs).into());
            }
            Reply::Manage(mgmt) => {
                put("_type", "setparam".into());
                put("mgmt_cfg", mgmt.to_text()?.into());
            }
            Reply::Configure { mgmt, system } => {
                put("_type", "setparam".into());
                put("cfgversion", mgmt.cfgversion.as_str().into());
                put("mgmt_cfg", mgmt.to_text()?.into());
                put("system_cfg", system.to_text().into());
            }
            Reply::Locate(on) => {
                put("_type", "cmd".into());
                put("cmd", if *on { "set-locate" } else { "unset-locate" }.into());
            }
            Reply::Kick(m) | Reply::Block(m) | Reply::Unblock(m) => {
                put("_type", "cmd".into());
                let cmd = match self {
                    Reply::Block(_) => "block-sta",
                    Reply::Unblock(_) => "unblock-sta",
                    _ => "kick-sta",
                };
                put("cmd", cmd.into());
                put("mac", alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]).into());
            }
            Reply::Reboot => {
                put("_type", "reboot".into());
                put("reboot_type", "soft".into());
            }
            Reply::FactoryReset => put("_type", "setdefault".into()),
        }
        put("server_time_in_utc", now_ms.to_string().into());
        // A map of strings and numbers always serializes.
        Ok(serde_json::to_vec(&m).unwrap_or_default())
    }
}
