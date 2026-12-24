//! UniFi devices without a UniFi controller (docs/unifi-devices.md): which
//! devices are ours, with which key, and what each report is answered with.
//!
//! - [`Control`]: the devices; [`Control::inform`] answers a report.
//! - [`switch`]: a switch's configuration from its ports' VLANs, for the
//!   models it knows ([`switch::profile`]).
//!
//! What it guarantees:
//! - Nothing is adopted by itself, only by [`Control::adopt`].
//! - **A key is stored before it is sent**: [`Control::adopt`] makes it, the
//!   caller saves it ([`Control::saved`]), and only the device's next report
//!   gets it. So no crash leaves a device with a key nobody knows.
//! - The factory key is public. Whoever uses it gets a key only while that
//!   device is being adopted, and never a configuration (it holds
//!   passwords): a device that comes back with it is listed as reset, for a
//!   person to adopt again.
//! - A configuration that a device does not confirm is sent
//!   [`MAX_SENDS`] times, then no more.
//!
//! Sans-IO; `#![no_std]` + `alloc`, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod switch;
#[cfg(test)]
mod tests;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use unifi_proto::cfg::{Cfg, CfgError};
use unifi_proto::discovery::Announcement;
use unifi_proto::reply::cfgversion;
use unifi_proto::{Key, Mac, MgmtCfg, Packet, Reply, Report};

/// Most devices managed.
pub const MAX_DEVICES: usize = 64;
/// Most devices listed that are not ours; the one not seen for longest goes.
pub const MAX_OTHERS: usize = 32;
/// A device not heard of for this long leaves the list of others.
pub const OTHERS_MS: u64 = 120_000;
/// Reports of devices that are not ours that are opened per second: the
/// factory key is public, so anyone can send them, and unpacking one takes
/// up to some milliseconds. More are answered like the others, unread.
pub const OTHERS_PER_SEC: u32 = 10;
/// Seconds between a device's reports.
pub const INTERVAL_SECS: u32 = 10;
/// A configuration not confirmed after this is sent again. Devices report
/// the old one once or twice while they apply the new one.
pub const RESEND_MS: u64 = 60_000;
/// How often a configuration is sent before the device counts as failed.
pub const MAX_SENDS: u8 = 3;

/// The current time.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// Milliseconds, never going back.
    pub mono_ms: u64,
    /// Unix time in milliseconds, for the device's log.
    pub unix_ms: u64,
}

/// Where a report or an announcement came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub ip: IpAddr,
    /// The network's name.
    pub network: String,
}

/// What must survive a restart, per device: secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub mac: Mac,
    pub key: Key,
    /// The device has used [`Saved::key`].
    pub confirmed: bool,
    /// The key before, while the new one is not confirmed.
    pub old_key: Option<Key>,
}

/// Where a configuration is on its way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The device has not reported since it was set.
    Waiting,
    /// Sent so many times, not confirmed yet.
    Sent(u8),
    /// The device has it. It does not check what it gets (a USC-8 confirms
    /// VLAN 9999), so this does not mean that it works.
    Applied,
    /// Not confirmed after [`MAX_SENDS`]: refused, or the device is cut off.
    Failed,
}

#[derive(Clone, Debug)]
struct Wanted {
    version: String,
    system: Cfg,
    delivery: Delivery,
    sent_ms: u64,
}

/// A device of ours.
#[derive(Clone, Debug)]
pub struct Device {
    saved: Saved,
    wanted: Option<Wanted>,
    action: Option<Reply>,
    /// Seen with the factory key since it was adopted.
    pub reset: bool,
    /// Its last report, and when.
    pub report: Option<Report>,
    pub seen_ms: Option<u64>,
}

impl Device {
    /// It uses the key it was given.
    pub fn adopted(&self) -> bool {
        self.saved.confirmed
    }

    /// `None`: no configuration set.
    pub fn delivery(&self) -> Option<Delivery> {
        self.wanted.as_ref().map(|w| w.delivery)
    }
}

/// A device that is not ours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Other {
    pub mac: Mac,
    pub model: String,
    pub version: String,
    pub hostname: String,
    /// In factory state: can be adopted. If not, it has another
    /// controller's key and must be reset first.
    pub factory: bool,
    /// It reports to this router, not only announces itself.
    pub informs: bool,
    pub place: Place,
    pub seen_ms: u64,
}

/// What to do with a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The body of a 200; `None`: 404, the device keeps trying.
    pub body: Option<Vec<u8>>,
    /// [`Control::saved`] changed: save it.
    pub save: bool,
}

const NOT_FOUND: Answer = Answer { body: None, save: false };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// [`MAX_DEVICES`] reached.
    Full,
    /// Not a device of ours.
    Unknown,
    /// Not listed as a device in factory state.
    NotWaiting,
    /// The inform address cannot be sent.
    Address,
}

/// All devices.
#[derive(Clone, Debug)]
pub struct Control {
    inform_url: String,
    devices: BTreeMap<Mac, Device>,
    others: Vec<Other>,
    /// Unknown devices' reports opened since this time.
    opened: (u64, u32),
}

impl Control {
    /// `inform_url`: where devices report, with this router's IP address.
    /// `saved`: the devices from before the restart.
    pub fn new(inform_url: &str, saved: Vec<Saved>) -> Result<Control, ControlError> {
        // Checked once, so that no answer can fail for it.
        mgmt(inform_url, String::new(), None, false).to_text().map_err(|_: CfgError| ControlError::Address)?;
        let device =
            |saved: Saved| Device { saved, wanted: None, action: None, reset: false, report: None, seen_ms: None };
        let devices = saved.into_iter().take(MAX_DEVICES).map(|s| (s.mac, device(s))).collect();
        Ok(Control { inform_url: inform_url.into(), devices, others: Vec::new(), opened: (0, 0) })
    }

    /// What to save when an [`Answer`] or a change asks for it.
    pub fn saved(&self) -> impl Iterator<Item = &Saved> {
        self.devices.values().map(|d| &d.saved)
    }

    pub fn device(&self, mac: Mac) -> Option<&Device> {
        self.devices.get(&mac)
    }

    /// Devices that are not ours, seen in the last [`OTHERS_MS`].
    pub fn others(&self, now: Now) -> impl Iterator<Item = &Other> {
        self.others.iter().filter(move |o| now.mono_ms.saturating_sub(o.seen_ms) < OTHERS_MS)
    }

    /// Takes a waiting device, or one of ours that was reset. **Save
    /// [`Control::saved`] before the next report is answered.** `random`:
    /// the device's new key.
    pub fn adopt(&mut self, mac: Mac, random: [u8; 16], now: Now) -> Result<(), ControlError> {
        let key = Key::new(random);
        if let Some(d) = self.devices.get_mut(&mac) {
            if !d.reset {
                return Err(ControlError::NotWaiting);
            }
            // The factory key proves nothing: the real device may still be
            // there with the old key.
            if d.saved.confirmed {
                d.saved.old_key = Some(d.saved.key);
            }
            (d.saved.key, d.saved.confirmed, d.reset) = (key, false, false);
            if let Some(w) = &mut d.wanted {
                w.delivery = Delivery::Waiting;
            }
            return Ok(());
        }
        if !self.others(now).any(|o| o.mac == mac && o.factory) {
            return Err(ControlError::NotWaiting);
        }
        if self.devices.len() >= MAX_DEVICES {
            return Err(ControlError::Full);
        }
        let saved = Saved { mac, key, confirmed: false, old_key: None };
        self.devices.insert(
            mac,
            Device { saved, wanted: None, action: None, reset: false, report: None, seen_ms: None },
        );
        self.others.retain(|o| o.mac != mac);
        Ok(())
    }

    /// Drops a device without telling it: it keeps its key and must be
    /// reset by hand. To let it go properly: [`Reply::FactoryReset`] first.
    pub fn forget(&mut self, mac: Mac) -> bool {
        self.devices.remove(&mac).is_some()
    }

    /// The configuration the device shall have. Its name comes from its
    /// text, so after a restart a device that runs it is left alone.
    pub fn configure(&mut self, mac: Mac, system: Cfg) -> Result<(), ControlError> {
        let version = version(&self.inform_url, &system);
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        d.wanted =
            Some(Wanted { version, system, delivery: Delivery::Waiting, sent_ms: 0 });
        Ok(())
    }

    /// Something to do once, with its next report: locate, reboot, reset.
    /// Lost with the answer if the connection breaks.
    pub fn act(&mut self, mac: Mac, action: Reply) -> Result<(), ControlError> {
        self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?.action = Some(action);
        Ok(())
    }

    /// An announcement on UDP 10001.
    pub fn announced(&mut self, a: Announcement, place: Place, now: Now) {
        if self.devices.contains_key(&a.mac) {
            return;
        }
        // A report says more.
        if self.others(now).any(|o| o.mac == a.mac && o.informs) {
            return;
        }
        self.other(Other {
            mac: a.mac,
            model: a.model,
            version: a.version,
            hostname: a.hostname,
            factory: a.factory,
            informs: false,
            place,
            seen_ms: now.mono_ms,
        });
    }

    /// Answers a report. `iv`: 16 random bytes, new for every call.
    pub fn inform(&mut self, body: &[u8], place: Place, iv: [u8; 16], now: Now) -> Answer {
        let Ok(p) = Packet::parse(body) else { return NOT_FOUND };
        let mac = p.mac();
        // A group address or none: no device.
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return NOT_FOUND;
        }
        let read = |key: &Key| p.open(key).ok().and_then(|json| Report::parse(&json, mac).ok());
        let Some(d) = self.devices.get_mut(&mac) else {
            if now.mono_ms.saturating_sub(self.opened.0) >= 1000 {
                self.opened = (now.mono_ms, 0);
            }
            self.opened.1 += 1;
            if self.opened.1 > OTHERS_PER_SEC {
                return NOT_FOUND;
            }
            let r = read(&Key::FACTORY);
            let factory = r.is_some();
            let r = r.unwrap_or_default();
            self.other(Other {
                mac,
                model: r.model,
                version: r.version,
                hostname: r.hostname,
                factory,
                informs: true,
                place,
                seen_ms: now.mono_ms,
            });
            return NOT_FOUND;
        };

        let answer = |key: &Key, reply: &Reply, save| Answer {
            body: reply.to_json(now.unix_ms).ok().map(|json| p.answer(key, iv, &json)),
            save,
        };
        let mut save = false;
        let report = if let Some(r) = read(&d.saved.key) {
            if !d.saved.confirmed {
                (d.saved.confirmed, d.saved.old_key, save) = (true, None, true);
            }
            r
        } else if let Some((r, old)) = d.saved.old_key.and_then(|k| Some((read(&k)?, k))) {
            // It was never reset: someone else used its address.
            (d.saved.key, d.saved.confirmed, d.saved.old_key, save) = (old, true, None, true);
            r
        } else if let Some(r) = read(&Key::FACTORY) {
            if d.saved.confirmed {
                d.reset = true;
                return NOT_FOUND;
            }
            let version = cfgversion([0; 8]);
            let give = Reply::Manage(mgmt(&self.inform_url, version, Some(d.saved.key), is_switch(&r)));
            return answer(&Key::FACTORY, &give, false);
        } else {
            return NOT_FOUND;
        };
        let key = d.saved.key;
        d.reset = false;
        d.seen_ms = Some(now.mono_ms);
        let running = report.cfgversion.clone();
        let switch = is_switch(&report);
        d.report = Some(report);

        if let Some(action) = d.action.take() {
            return answer(&key, &action, save);
        }
        if let Some(w) = &mut d.wanted {
            if running == w.version {
                w.delivery = Delivery::Applied;
            } else {
                let sent = match w.delivery {
                    // Applied, but not any more: from the start.
                    Delivery::Waiting | Delivery::Applied => Some(0),
                    Delivery::Sent(n) if now.mono_ms.saturating_sub(w.sent_ms) >= RESEND_MS => Some(n),
                    Delivery::Sent(_) | Delivery::Failed => None,
                };
                if let Some(n) = sent {
                    if n >= MAX_SENDS {
                        w.delivery = Delivery::Failed;
                    } else {
                        (w.delivery, w.sent_ms) = (Delivery::Sent(n + 1), now.mono_ms);
                        let mgmt = mgmt(&self.inform_url, w.version.clone(), None, switch);
                        return answer(&key, &Reply::Configure { mgmt, system: w.system.clone() }, save);
                    }
                }
            }
        }
        answer(&key, &Reply::Noop { interval_secs: INTERVAL_SECS }, save)
    }

    fn other(&mut self, new: Other) {
        self.others.retain(|o| o.mac != new.mac && new.seen_ms.saturating_sub(o.seen_ms) < OTHERS_MS);
        if self.others.len() >= MAX_OTHERS
            && let Some(oldest) = (0..self.others.len()).min_by_key(|&i| self.others[i].seen_ms)
        {
            self.others.remove(oldest);
        }
        self.others.push(new);
    }
}

/// FNV-1a over the text: tells configurations apart, no more.
fn version(inform_url: &str, system: &Cfg) -> String {
    let text = system.to_text();
    let hash = inform_url.bytes().chain([0]).chain(text.bytes()).fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    cfgversion(hash.to_be_bytes())
}

/// By its ports: an access point has one or two.
fn is_switch(r: &Report) -> bool {
    r.ports.len() > 2
}

fn mgmt(inform_url: &str, cfgversion: String, key: Option<Key>, fast_apply: bool) -> MgmtCfg {
    MgmtCfg { cfgversion, key, inform_url: inform_url.into(), fast_apply }
}
