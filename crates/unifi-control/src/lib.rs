//! UniFi devices without a UniFi controller (docs/unifi-devices.md): which
//! devices are ours, with which key, and what each report is answered with.
//!
//! - [`Control`]: the devices; [`Control::inform`] answers a report.
//! - [`switch`]: a switch's configuration from its ports' VLANs, for the
//!   models it knows ([`switch::support`]).
//! - [`ap`]: an access point's, from its Wi-Fi networks.
//! - [`history`]: where each Wi-Fi client was.
//! - [`import`], [`import_ap`]: the way back, from what another controller gave it.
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
//! - A device of another controller is taken over with that controller's key
//!   ([`Control::take`]), given by a person, and only once a report opens
//!   with it. It keeps running what it has until it is configured.
//! - A device let go ([`Control::leave`]) keeps its key here until it is seen
//!   without it: nobody has to press a reset button for a lost answer.
//! - A configuration that a device does not confirm is sent
//!   [`MAX_SENDS`] times, then no more; nor to one that went silent.
//! - One device at a time gets a configuration: a mistake that cuts
//!   devices off stops at the first.
//!
//! Sans-IO; `#![no_std]` + `alloc`, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod air;
pub mod ap;
pub mod channel;
pub mod flow;
pub mod history;
pub mod import;
pub mod import_ap;
pub mod roam;
pub mod away;
pub mod saved;
pub mod speed;
pub mod switch;
pub mod warn;
#[cfg(test)]
mod tests;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use unifi_proto::cfg::Cfg;
use unifi_proto::discovery::Announcement;
use unifi_proto::reply::cfgversion;
use unifi_proto::{INFORM_PATH, INFORM_PORT, Key, Mac, MgmtCfg, Packet, Reply, Report};

/// Most devices managed.
pub const MAX_DEVICES: usize = 64;
/// Most devices listed that are not ours; the one not seen for longest goes.
pub const MAX_OTHERS: usize = 32;
/// A device not heard of for this long leaves the list of others.
pub const OTHERS_MS: u64 = 120_000;
/// Reports of devices that are not ours that are opened per second: the
/// factory key is public, so anyone can send them, and unpacking one takes
/// up to some milliseconds. More are answered like the others, unread. As
/// many again that name a device of ours and do not open with its key.
pub const OTHERS_PER_SEC: u32 = 10;
/// Seconds between a device's reports.
pub const INTERVAL_SECS: u32 = 10;
/// A configuration not confirmed after this is sent again. Devices report
/// the old one once or twice while they apply the new one.
pub const RESEND_MS: u64 = 60_000;
/// How often a configuration is sent before the device counts as failed.
pub const MAX_SENDS: u8 = 3;
/// A device given a key may use it only this much later (a USC-8: 78 s), and
/// reports with the factory key until then.
pub const TAKES_KEY_MS: u64 = 180_000;
/// One silent for this long with its key, but reporting with the factory
/// key, was reset. Six reports.
const SILENT_MS: u64 = 60_000;

/// A device silent for this long after a configuration has failed.
pub const GIVE_UP_MS: u64 = RESEND_MS * MAX_SENDS as u64;

/// The current time.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// Milliseconds since the start, never going back.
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
    /// This router's address there: where a device of ours reports.
    pub router: IpAddr,
}

impl Place {
    fn inform_url(&self) -> String {
        inform_url(self.router)
    }
}

fn inform_url(router: IpAddr) -> String {
    format!("http://{}{INFORM_PATH}", SocketAddr::new(router, INFORM_PORT))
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
    /// Taken over ([`Control::take`]), and no configuration of ours applied
    /// yet: it runs the one of the controller before, whose version says
    /// nothing here. Adopted again: until it uses the new key.
    pub foreign: bool,
}

impl Saved {
    /// A device's address, and no factory key: everybody has that one.
    pub fn valid(&self) -> bool {
        self.mac[0] & 1 == 0
            && self.mac != [0; 6]
            && !self.key.is_factory()
            && !self.old_key.is_some_and(|k| k.is_factory())
    }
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

/// After its first configuration a switch must have its links back for this
/// long: only then one never tried before gets another one.
const SETTLE_MS: u64 = 30_000;

/// A switch's first configuration under way ([`Control::first`]).
#[derive(Clone, Debug)]
struct First {
    /// Ports with a link, and those feeding a device, before it.
    before: Vec<(u8, bool, bool)>,
    /// All of them are back since then.
    good_ms: Option<u64>,
    /// [`Check::defaults_only`].
    defaults: bool,
}

/// How a first configuration goes ([`Control::first`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// It may only be sent the defaults yet.
    pub defaults_only: bool,
    /// Ports that lost their link or their power since.
    pub lost: Vec<u8>,
}

impl First {
    fn of(r: &Report, defaults: bool) -> First {
        let state = |p: &unifi_proto::report::Port| (p.idx, p.up, p.poe_good);
        First { before: r.ports.iter().map(state).filter(|p| p.1 || p.2).collect(), good_ms: None, defaults }
    }

    fn lost(&self, r: &Report) -> Vec<u8> {
        let back = |&&(idx, up, fed): &&(u8, bool, bool)| {
            r.ports.iter().any(|p| p.idx == idx && (p.up || !up) && (p.poe_good || !fed))
        };
        self.before.iter().filter(|p| !back(p)).map(|p| p.0).collect()
    }
}

#[derive(Clone, Debug)]
struct Wanted {
    system: Cfg,
    /// Where it shall report with it.
    router: IpAddr,
    delivery: Delivery,
    sent_ms: u64,
}

/// Blinking asked for, or its end ([`Control::locate`]).
#[derive(Clone, Copy, Debug)]
struct Locate {
    on: bool,
    ends_ms: u64,
    sent: u8,
}

/// A port's power off and on again ([`Control::power_cycle`]). Not saved: a
/// router that restarts meanwhile finds a configuration that is not the
/// wanted one, and sends that.
#[derive(Clone, Debug)]
struct Power {
    port: u8,
    /// What the switch runs before and after.
    system: Cfg,
    router: IpAddr,
    step: Step,
    /// Since when it is in that step.
    since_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Asked,
    /// Sent; since when the switch has it.
    Off(Option<u64>),
    /// The normal configuration, sent so many times.
    On(u8),
}

impl Power {
    /// Its configuration while the port is off.
    fn off(&self) -> Cfg {
        let mut c = self.system.clone();
        // A port's number and a word: always a line.
        let _ = c.set(&poe_key(self.port), "shutdown");
        c
    }
}

fn poe_key(port: u8) -> String {
    format!("switch.port.{port}.poe")
}

/// A device of ours.
#[derive(Clone, Debug)]
pub struct Device {
    saved: Saved,
    wanted: Option<Wanted>,
    /// The version last sent and when, until the device has it: it works
    /// through all it gets, so nothing else is sent on top ([`RESEND_MS`]).
    flying: Option<(String, u64)>,
    first: Option<First>,
    action: Option<Reply>,
    /// Clients to disconnect, one with each report ([`Control::kick`]).
    kicks: Vec<Mac>,
    /// Clients it does not take for a while ([`Control::keep_away`]).
    away: Vec<Away>,
    /// When it was asked to restart ([`Control::restart`]).
    restart_ms: Option<u64>,
    locate: Option<Locate>,
    /// Its lights are to be off ([`Control::leds`]).
    dark: bool,
    power: Option<Power>,
    /// Being let go ([`Control::leave`]).
    leaving: bool,
    /// When it was last sent its key; 0 for one from before the restart.
    given_ms: Option<u64>,
    /// Seen with the factory key since it was adopted, and silent with its
    /// own ([`Device::gone`]).
    pub reset: bool,
    /// Its last report, and when.
    pub report: Option<Report>,
    pub seen_ms: Option<u64>,
    /// When an access point last said what its Wi-Fi does; not in each report.
    pub wifi_ms: Option<u64>,
    /// How much goes through it now.
    pub speeds: speed::Speeds,
    /// Where that report came from.
    pub place: Option<Place>,
}

impl Device {
    fn new(saved: Saved, given_ms: Option<u64>) -> Device {
        Device {
            saved,
            wanted: None,
            flying: None,
            first: None,
            action: None,
            kicks: Vec::new(),
            away: Vec::new(),
            restart_ms: None,
            locate: None,
            dark: false,
            power: None,
            leaving: false,
            given_ms,
            reset: false,
            report: None,
            seen_ms: None,
            wifi_ms: None,
            speeds: speed::Speeds::default(),
            place: None,
        }
    }

    /// It, or what a port of it feeds, was asked to restart.
    pub fn restarting(&self) -> bool {
        self.restart_ms.is_some() || self.power.is_some()
    }

    /// A report with the factory key means that it does not have ours. That
    /// key is public, so only once the device has been silent with its own
    /// (after a restart: since then), and could not still be taking one.
    fn gone(&self, now: Now) -> bool {
        let past = |t: u64, ms| now.mono_ms.saturating_sub(t) >= ms;
        past(self.seen_ms.unwrap_or(0), SILENT_MS)
            && (self.saved.confirmed || self.given_ms.is_none_or(|t| past(t, TAKES_KEY_MS)))
    }

    pub fn mac(&self) -> Mac {
        self.saved.mac
    }

    /// Something sent to it may still be on its way.
    fn flying(&self, now: Now) -> bool {
        self.flying.as_ref().is_some_and(|f| now.mono_ms.saturating_sub(f.1) < RESEND_MS)
    }

    /// [`Control::leave`] was called, it has not gone yet.
    pub fn leaving(&self) -> bool {
        self.leaving
    }

    /// It uses the key it was given.
    pub fn adopted(&self) -> bool {
        self.saved.confirmed
    }

    /// Its own address is in a tagged VLAN, by the version it runs, or
    /// because it reports from where it was just sent: a USC-8's first
    /// report from there can still name the version before.
    pub fn tagged(&self) -> bool {
        let sent = |w: &Wanted| in_tagged(&w.system) && self.place.as_ref().is_some_and(|p| p.router == w.router);
        let ours = !self.saved.foreign;
        ours && self.report.as_ref().is_some_and(tagged_management) || self.wanted.as_ref().is_some_and(sent)
    }

    /// It still runs another controller's configuration ([`Saved::foreign`]).
    pub fn foreign(&self) -> bool {
        self.saved.foreign
    }

    /// It blinks, or was just told to.
    pub fn locating(&self) -> bool {
        self.locate.map_or(self.report.as_ref().is_some_and(|r| r.locating == Some(true)), |l| l.on)
    }

    /// The port whose power is being switched off and on.
    pub fn power_cycling(&self) -> Option<u8> {
        self.power.as_ref().map(|p| p.port)
    }

    /// It reports, so what is asked of it now happens now.
    fn reports(&self, now: Now) -> bool {
        self.seen_ms.is_some_and(|t| now.mono_ms.saturating_sub(t) <= ASK_MS)
    }

    /// Nothing is on its way to it, and it stays ours.
    fn settled(&self, now: Now) -> bool {
        let sending = matches!(self.delivery(), Some(Delivery::Waiting | Delivery::Sent(_)));
        !self.leaving && !self.reset && self.saved.confirmed && !self.flying(now) && !sending && self.power.is_none()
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
    /// controller's key: it must be reset first, or taken over with that key.
    pub factory: bool,
    /// It reports to this router, not only announces itself.
    pub informs: bool,
    pub place: Place,
    pub seen_ms: u64,
    /// The key to take it over with, and whether a report since did not open
    /// with it ([`Control::take`]).
    pub key: Option<(Key, bool)>,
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
    /// Not listed as another controller's device that reports here.
    NotForeign,
    /// The factory key takes nothing over: [`Control::adopt`].
    FactoryKey,
    /// Not a client of that access point now, or another access point.
    NoClient,
    /// [`MAX_KICKS`] wait already.
    Busy,
    /// It does not report now.
    Away,
    /// It is taking other settings, or a key, or is being let go.
    Updating,
    /// The port feeds nothing now, or leads to the router.
    NoPower,
}

/// A restart, blinking and the like are for a device that reports, with a
/// report within this time: not for one that comes back hours later.
const ASK_MS: u64 = 60_000;
/// Blinking ends by itself after this long.
const LOCATE_MS: u64 = 300_000;
/// How often a device is told to blink, or to stop, while it says otherwise.
const LOCATE_SENDS: u8 = 3;
/// A port's power stays off for at least this long, and is given back after
/// so long whatever the switch says.
const POWER_OFF_MS: u64 = 5_000;
const POWER_OFF_MAX_MS: u64 = 60_000;
/// How long a client is kept away from an access point.
pub const AWAY_MS: u64 = 180_000;

/// A client an access point does not take.
#[derive(Clone, Copy, Debug)]
struct Away {
    client: Mac,
    ends_ms: u64,
    /// 0: nothing said yet, 1: blocked, 2: disconnected too, 3: let in once.
    step: u8,
}

/// Clients of one access point waiting to be disconnected.
const MAX_KICKS: usize = 16;

/// All devices.
#[derive(Clone, Debug)]
pub struct Control {
    devices: BTreeMap<Mac, Device>,
    others: Vec<Other>,
    /// Reports opened with the factory key since this time: of unknown
    /// devices, and of ours.
    opened: [(u64, u32); 2],
}

/// One more this second ([`OTHERS_PER_SEC`])?
fn may_open(opened: &mut (u64, u32), now: Now) -> bool {
    if now.mono_ms.saturating_sub(opened.0) >= 1000 {
        *opened = (now.mono_ms, 0);
    }
    opened.1 += 1;
    opened.1 <= OTHERS_PER_SEC
}

impl Control {
    /// `saved`: the devices from before the restart.
    pub fn new(saved: Vec<Saved>) -> Control {
        let devices = saved.into_iter().take(MAX_DEVICES).map(|s| (s.mac, Device::new(s, Some(0)))).collect();
        Control { devices, others: Vec::new(), opened: [(0, 0); 2] }
    }

    /// Adds a backup's devices. One that is here already stays as it is:
    /// its key is the newer one.
    pub fn merge(&mut self, saved: &[Saved]) -> Result<(), ControlError> {
        let new = saved.iter().filter(|s| !self.devices.contains_key(&s.mac));
        if self.devices.len() + new.clone().count() > MAX_DEVICES {
            return Err(ControlError::Full);
        }
        let new: Vec<_> = new.map(|s| (s.mac, Device::new(s.clone(), Some(0)))).collect();
        self.others.retain(|o| !new.iter().any(|(mac, _)| *mac == o.mac));
        self.devices.extend(new);
        Ok(())
    }

    /// What to save when an [`Answer`] or a change asks for it.
    pub fn saved(&self) -> impl Iterator<Item = &Saved> {
        self.devices.values().map(|d| &d.saved)
    }

    pub fn devices(&self) -> impl Iterator<Item = &Device> {
        self.devices.values()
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
            (d.leaving, d.given_ms) = (false, None);
            // All for the network it was in before the reset.
            (d.wanted, d.report, d.place, d.first, d.flying) = (None, None, None, None, None);
            (d.power, d.locate, d.restart_ms) = (None, None, None);
            return Ok(());
        }
        if !self.others(now).any(|o| o.mac == mac && o.factory) {
            return Err(ControlError::NotWaiting);
        }
        if self.devices.len() >= MAX_DEVICES {
            return Err(ControlError::Full);
        }
        let saved = Saved { mac, key, confirmed: false, old_key: None, foreign: false };
        self.devices.insert(mac, Device::new(saved, None));
        self.others.retain(|o| o.mac != mac);
        Ok(())
    }

    /// Takes over a device that another controller manages, with the key it
    /// has from there: from its next report that opens with it, it is ours
    /// ([`Answer::save`]). Until then nothing changes, for the device neither.
    pub fn take(&mut self, mac: Mac, key: Key, now: Now) -> Result<(), ControlError> {
        if key.is_factory() {
            return Err(ControlError::FactoryKey);
        }
        if !self.others(now).any(|o| o.mac == mac && o.informs && !o.factory) {
            return Err(ControlError::NotForeign);
        }
        if self.devices.len() >= MAX_DEVICES {
            return Err(ControlError::Full);
        }
        if let Some(o) = self.others.iter_mut().find(|o| o.mac == mac) {
            o.key = Some((key, false));
        }
        Ok(())
    }

    /// Lets a device go: told to go back to factory state at each of its
    /// reports, and dropped once it is there. Not saved: after a restart it
    /// is ours again, or listed as reset.
    pub fn leave(&mut self, mac: Mac) -> Result<(), ControlError> {
        self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?.leaving = true;
        Ok(())
    }

    /// Drops a device without telling it: if it still has its key, it must
    /// be reset by hand. For one that is not there any more.
    pub fn forget(&mut self, mac: Mac) -> bool {
        self.devices.remove(&mac).is_some()
    }

    /// Its lights on or off, from its next configuration on: a change sends
    /// that again. Before [`Self::configure`].
    pub fn leds(&mut self, mac: Mac, on: bool) {
        if let Some(d) = self.devices.get_mut(&mac)
            && d.dark == on
        {
            d.dark = !on;
            if let Some(w) = &mut d.wanted {
                w.delivery = Delivery::Waiting;
            }
        }
    }

    /// The configuration the device shall have. Its version comes from its
    /// text and the router's address, so after a restart a device that runs
    /// it is left alone. `router`: this router's address in the network the
    /// device is in with it; applied only once it reports from there.
    pub fn configure(&mut self, mac: Mac, system: Cfg, router: IpAddr) -> Result<(), ControlError> {
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        // The same again changes nothing, or a failed one would be retried.
        if d.wanted.as_ref().is_none_or(|w| w.system != system || w.router != router) {
            d.wanted = Some(Wanted { system, router, delivery: Delivery::Waiting, sent_ms: 0 });
        }
        Ok(())
    }

    /// This is a move to another network that the device was sent and has not
    /// made (yet): nothing says any more that it is reached there, but it
    /// keeps being sent this until it fails.
    pub fn moving(&self, mac: Mac, system: &Cfg, router: IpAddr) -> bool {
        self.devices.get(&mac).is_some_and(|d| {
            let sent = |w: &Wanted| matches!(w.delivery, Delivery::Sent(_) | Delivery::Failed) && w.router == router && w.system == *system;
            d.wanted.as_ref().is_some_and(sent) && d.place.as_ref().is_some_and(|p| p.router != router)
        })
    }

    /// `Some` while a device's first configuration is not known to be good:
    /// until it is applied and every port is back for [`SETTLE_MS`], or
    /// [`Control::retry`]. For a model that was not tried (`untested`), from
    /// its first report, and it may only be sent the defaults. For one taken
    /// over, from when that is sent: all at once, as it has settings already,
    /// which the defaults would open. Not known any more after a restart:
    /// then `None`, it has a configuration.
    pub fn first(&mut self, mac: Mac, untested: bool, now: Now) -> Option<Check> {
        let d = self.devices.get_mut(&mac)?;
        let r = d.report.as_ref()?;
        // What it was given with its key.
        if untested && !d.saved.foreign && r.cfgversion == cfgversion([0; 8]) {
            d.first.get_or_insert_with(|| First::of(r, true));
            return Some(Check { defaults_only: true, lost: Vec::new() });
        }
        let applied = d.delivery() == Some(Delivery::Applied);
        let f = d.first.as_mut()?;
        let lost = f.lost(r);
        if !applied || !lost.is_empty() {
            f.good_ms = None;
        } else if now.mono_ms.saturating_sub(*f.good_ms.get_or_insert(now.mono_ms)) >= SETTLE_MS {
            d.first = None;
            return None;
        }
        Some(Check { defaults_only: f.defaults, lost })
    }

    /// Send the device nothing (more): it keeps what it has.
    pub fn unconfigure(&mut self, mac: Mac) {
        if let Some(d) = self.devices.get_mut(&mac) {
            d.wanted = None;
        }
    }

    /// Send a failed configuration again, or go on after the first one
    /// though a port is not back ([`Control::first`]).
    pub fn retry(&mut self, mac: Mac) -> Result<(), ControlError> {
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        if d.delivery() == Some(Delivery::Applied) {
            d.first = None;
        }
        if let Some(w) = d.wanted.as_mut().filter(|w| w.delivery == Delivery::Failed) {
            w.delivery = Delivery::Waiting;
        }
        Ok(())
    }

    /// Fails what was sent to devices that went silent. Call it now and
    /// then; [`Control::inform`] does too.
    pub fn expire(&mut self, now: Now) {
        for w in self.devices.values_mut().filter_map(|d| d.wanted.as_mut()) {
            if matches!(w.delivery, Delivery::Sent(_)) && now.mono_ms.saturating_sub(w.sent_ms) >= GIVE_UP_MS {
                w.delivery = Delivery::Failed;
            }
        }
    }

    /// Something to do once, with its next report: locate, reboot, reset.
    /// Lost with the answer if the connection breaks.
    pub fn act(&mut self, mac: Mac, action: Reply) -> Result<(), ControlError> {
        self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?.action = Some(action);
        Ok(())
    }

    /// Disconnect a client of an access point with its next reports. Never
    /// another access point on the mesh link.
    pub fn kick(&mut self, mac: Mac, client: Mac) -> Result<(), ControlError> {
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        let wifis = d.report.as_ref().map_or(&[][..], |r| &r.wifis);
        if client == [0; 6] || !wifis.iter().any(|w| w.usage == "user" && w.clients.iter().any(|c| c.mac == client)) {
            return Err(ControlError::NoClient);
        }
        if d.kicks.contains(&client) {
            return Ok(());
        }
        if d.kicks.len() >= MAX_KICKS {
            return Err(ControlError::Busy);
        }
        d.kicks.push(client);
        Ok(())
    }

    /// Do not let this client of an access point connect to it for
    /// [`AWAY_MS`], so that it has to choose another one.
    pub fn keep_away(&mut self, mac: Mac, client: Mac, now: Now) -> Result<(), ControlError> {
        // Whether it may be asked, and is there.
        self.kick(mac, client)?;
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        d.kicks.retain(|c| *c != client);
        d.away.retain(|a| a.client != client);
        if d.away.len() >= MAX_KICKS {
            return Err(ControlError::Busy);
        }
        d.away.push(Away { client, ends_ms: now.mono_ms + AWAY_MS, step: 0 });
        Ok(())
    }

    /// The clients kept away, or not surely let in again: (access point,
    /// client). To be saved ([`away`]), for [`Self::let_in`] after a restart.
    pub fn blocked(&self) -> Vec<(Mac, Mac)> {
        self.devices.values().flat_map(|d| d.away.iter().map(|a| (d.mac(), a.client))).collect()
    }

    /// Let it connect there again: one kept away before this router
    /// restarted ([`Self::blocked`]).
    pub fn let_in(&mut self, mac: Mac, client: Mac, now: Now) {
        if let Some(d) = self.devices.get_mut(&mac)
            && d.away.len() < MAX_KICKS
            && !d.away.iter().any(|a| a.client == client)
        {
            d.away.push(Away { client, ends_ms: now.mono_ms, step: 2 });
        }
    }

    /// Restart a device with its next report. Not while it takes settings:
    /// it could come back with half of them.
    pub fn restart(&mut self, mac: Mac, now: Now) -> Result<(), ControlError> {
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        if !d.reports(now) {
            return Err(ControlError::Away);
        }
        if !d.settled(now) {
            return Err(ControlError::Updating);
        }
        d.restart_ms = Some(now.mono_ms);
        Ok(())
    }

    /// Blink, to find a device, for [`LOCATE_MS`] at most; or stop.
    pub fn locate(&mut self, mac: Mac, on: bool, now: Now) -> Result<(), ControlError> {
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        if !d.reports(now) {
            return Err(ControlError::Away);
        }
        d.locate = Some(Locate { on, ends_ms: now.mono_ms + LOCATE_MS, sent: 0 });
        Ok(())
    }

    /// Takes the power from what a switch's port feeds, and gives it back:
    /// restarts a device that hangs. By its configuration, so only with one of
    /// ours that it runs. `uplinks`: the ports towards the router, never
    /// switched off (none known: none is).
    pub fn power_cycle(&mut self, mac: Mac, port: u8, uplinks: &[u8], now: Now) -> Result<(), ControlError> {
        let d = self.devices.get_mut(&mac).ok_or(ControlError::Unknown)?;
        if !d.reports(now) {
            return Err(ControlError::Away);
        }
        if !d.settled(now) || d.restart_ms.is_some() || d.first.is_some() || d.delivery() != Some(Delivery::Applied) {
            return Err(ControlError::Updating);
        }
        let feeds = d.report.as_ref().is_some_and(|r| r.ports.iter().any(|p| p.idx == port && p.poe_good && !p.uplink));
        let w = d.wanted.as_ref().filter(|w| w.system.get(&poe_key(port)) == Some("auto"));
        let Some(w) = w.filter(|_| feeds && !uplinks.is_empty() && !uplinks.contains(&port)) else {
            return Err(ControlError::NoPower);
        };
        let (system, router) = (w.system.clone(), w.router);
        d.power = Some(Power { port, system, router, step: Step::Asked, since_ms: now.mono_ms });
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
            key: None,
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
        self.expire(now);
        let busy = self
            .devices
            .values()
            .any(|d| d.saved.mac != mac && (matches!(d.delivery(), Some(Delivery::Sent(_))) || d.flying(now)));
        let read = |key: &Key| p.open(key).ok().and_then(|json| Report::parse(&json, mac).ok());
        let Some(d) = self.devices.get_mut(&mac) else {
            if !may_open(&mut self.opened[0], now) {
                return NOT_FOUND;
            }
            let r = read(&Key::FACTORY);
            let factory = r.is_some();
            let r = r.unwrap_or_default();
            // Reset meanwhile: no key to try any more.
            let key = self.others(now).find(|o| o.mac == mac).and_then(|o| o.key).filter(|_| !factory);
            if let Some((key, _)) = key
                && read(&key).is_some()
                && self.devices.len() < MAX_DEVICES
            {
                let saved = Saved { mac, key, confirmed: true, old_key: None, foreign: true };
                self.devices.insert(mac, Device::new(saved, None));
                self.others.retain(|o| o.mac != mac);
                return Answer { save: true, ..self.inform(body, place, iv, now) };
            }
            self.other(Other {
                mac,
                model: r.model,
                version: r.version,
                hostname: r.hostname,
                factory,
                informs: true,
                place,
                seen_ms: now.mono_ms,
                key: key.map(|(k, _)| (k, true)),
            });
            return NOT_FOUND;
        };

        let answer = |key: &Key, reply: &Reply, save| Answer {
            body: reply.to_json(now.unix_ms).ok().map(|json| p.answer(key, iv, &json)),
            save,
        };
        let mut save = false;
        let mut report = if let Some(r) = read(&d.saved.key) {
            if !d.saved.confirmed {
                // It was reset: nothing of another controller is left.
                (d.saved.confirmed, d.saved.old_key, d.saved.foreign, save) = (true, None, false, true);
            }
            r
        } else if let Some((r, old)) = d.saved.old_key.and_then(|k| Some((read(&k)?, k))) {
            // It was never reset: someone else used its address.
            (d.saved.key, d.saved.confirmed, d.saved.old_key, save) = (old, true, None, true);
            r
        } else if let Some(r) = may_open(&mut self.opened[1], now).then(|| read(&Key::FACTORY)).flatten() {
            if d.leaving {
                if !d.gone(now) {
                    return NOT_FOUND;
                }
                self.devices.remove(&mac);
                self.other(Other {
                    mac,
                    model: r.model,
                    version: r.version,
                    hostname: r.hostname,
                    factory: true,
                    informs: true,
                    place,
                    seen_ms: now.mono_ms,
                    key: None,
                });
                return Answer { body: None, save: true };
            }
            if d.saved.confirmed {
                // Else it could be anyone, while the device itself reports.
                d.reset |= d.gone(now);
                return NOT_FOUND;
            }
            d.given_ms = Some(now.mono_ms);
            let version = cfgversion([0; 8]);
            let give = Reply::Manage(mgmt(place.inform_url(), version, Some(d.saved.key), is_switch(&r), !d.dark));
            return answer(&Key::FACTORY, &give, false);
        } else {
            return NOT_FOUND;
        };
        let key = d.saved.key;
        d.reset = false;
        d.seen_ms = Some(now.mono_ms);
        let running = report.cfgversion.clone();
        let switch = is_switch(&report);
        if !report.radios.is_empty() || !report.wifis.is_empty() {
            d.wifi_ms = d.seen_ms;
        }
        d.speeds.heard(&report, now.mono_ms);
        // A USC-8's first report after its inform address changed lists none.
        if let Some(old) = d.report.take() {
            if report.ports.is_empty() {
                (report.ports, report.neighbors) = (old.ports, old.neighbors);
                (report.stp_priority, report.stp_root) = (report.stp_priority.or(old.stp_priority), report.stp_root.or(old.stp_root));
            }
            // An access point's reports about an event have none of these.
            report.locating = report.locating.or(old.locating);
            if report.load.is_none() {
                (report.load, report.memory) = (old.load, old.memory);
            }
            if report.radios.is_empty() && report.wifis.is_empty() {
                (report.radios, report.wifis, report.uplink) = (old.radios, old.wifis, old.uplink);
            }
        }
        d.report = Some(report);
        if let Some(l) = &mut d.locate
            && l.on
            && now.mono_ms >= l.ends_ms
        {
            // Silent all the time: it was never told.
            d.locate = (l.sent > 0).then_some(Locate { on: false, sent: 0, ..*l });
        }
        let router = place.router;
        // What it shall have was made for where it was ([`Control::configure`]
        // follows each report): not sent to it here.
        let moved = d.place.as_ref().is_some_and(|p| p.router != router);
        d.place = Some(place);
        if d.leaving {
            return answer(&key, &Reply::FactoryReset, save);
        }

        if let Some(action) = d.action.take() {
            return answer(&key, &action, save);
        }
        if d.restart_ms.take().is_some_and(|t| now.mono_ms.saturating_sub(t) <= ASK_MS) {
            return answer(&key, &Reply::Reboot, save);
        }
        if let Some(l) = &mut d.locate {
            let does = d.report.as_ref().and_then(|r| r.locating) == Some(l.on);
            if l.sent == 0 || (!does && l.sent < LOCATE_SENDS) {
                l.sent += 1;
                return answer(&key, &Reply::Locate(l.on), save);
            }
            if !l.on {
                d.locate = None;
            }
        }
        // Blocked, then disconnected if that alone did not do it. The end is
        // said twice, should one answer be lost.
        if let Some(i) = d.away.iter().position(|a| a.step < 2 || now.mono_ms >= a.ends_ms) {
            let a = &mut d.away[i];
            let client = a.client;
            if now.mono_ms >= a.ends_ms {
                a.step = a.step.max(2) + 1;
                if a.step >= 4 {
                    d.away.remove(i);
                }
                return answer(&key, &Reply::Unblock(client), save);
            }
            a.step += 1;
            let reply = if a.step == 1 { Reply::Block(client) } else { Reply::Kick(client) };
            return answer(&key, &reply, save);
        }
        if !d.kicks.is_empty() {
            return answer(&key, &Reply::Kick(d.kicks.remove(0)), save);
        }
        if d.flying.as_ref().is_some_and(|f| f.0 == running) {
            d.flying = None;
        }
        let flying = d.flying(now);
        // Not started in time, or it moved: its wanted configuration is due.
        d.power.take_if(|p| p.router != router || (p.step == Step::Asked && now.mono_ms.saturating_sub(p.since_ms) > ASK_MS));
        if let Some(p) = &mut d.power {
            let (url, off) = (inform_url(p.router), p.off());
            let off_version = version(&url, &off, d.dark);
            let since = |t: u64| now.mono_ms.saturating_sub(t);
            let send = match p.step {
                Step::Asked if busy || flying => None,
                Step::Asked => {
                    (p.step, p.since_ms) = (Step::Off(None), now.mono_ms);
                    Some(off)
                }
                Step::Off(has) => {
                    let has = has.or((running == off_version).then_some(now.mono_ms));
                    let fed = d.report.as_ref().is_some_and(|r| r.ports.iter().any(|q| q.idx == p.port && q.poe_good));
                    p.step = Step::Off(has);
                    let done = !fed && has.is_some_and(|t| since(t) >= POWER_OFF_MS);
                    // Also without an answer: it may still take it.
                    (done || since(p.since_ms) >= POWER_OFF_MAX_MS).then(|| {
                        (p.step, p.since_ms) = (Step::On(1), now.mono_ms);
                        p.system.clone()
                    })
                }
                // Reports of the old one, while it applies this one. Never given
                // up while it reports the port off.
                Step::On(n) if running == off_version => (since(p.since_ms) >= RESEND_MS).then(|| {
                    (p.step, p.since_ms) = (Step::On(n.saturating_add(1)), now.mono_ms);
                    p.system.clone()
                }),
                // It has it, or the wanted one is sent as to any other.
                Step::On(_) => None,
            };
            let done = send.is_none() && matches!(p.step, Step::On(_)) && running != off_version;
            // One that takes nothing does not hold up the others for ever.
            let holds = !matches!(p.step, Step::On(n) if n > MAX_SENDS);
            if let Some(system) = send {
                let version = version(&url, &system, d.dark);
                if holds {
                    d.flying = Some((version.clone(), now.mono_ms));
                }
                return answer(&key, &Reply::Configure { mgmt: mgmt(url, version, None, switch, !d.dark), system }, save);
            }
            if done {
                d.power = None;
            } else {
                return answer(&key, &Reply::Noop { interval_secs: INTERVAL_SECS }, save);
            }
        }
        if let Some(w) = &mut d.wanted {
            let inform_url = inform_url(w.router);
            let version = version(&inform_url, &w.system, d.dark);
            if running == version && router == w.router {
                w.delivery = Delivery::Applied;
                save |= core::mem::take(&mut d.saved.foreign);
            } else if moved {
                if w.delivery == Delivery::Applied {
                    w.delivery = Delivery::Waiting;
                }
            } else {
                let sent = match w.delivery {
                    // Applied, but not any more: from the start.
                    Delivery::Waiting | Delivery::Applied => (!busy && !flying).then_some(0),
                    Delivery::Sent(n) if now.mono_ms.saturating_sub(w.sent_ms) >= RESEND_MS => Some(n),
                    Delivery::Sent(_) | Delivery::Failed => None,
                };
                if let Some(n) = sent {
                    if n >= MAX_SENDS {
                        w.delivery = Delivery::Failed;
                    } else {
                        if d.saved.foreign && n == 0 {
                            d.first = d.report.as_ref().map(|r| First::of(r, false));
                        }
                        (w.delivery, w.sent_ms) = (Delivery::Sent(n + 1), now.mono_ms);
                        d.flying = Some((version.clone(), now.mono_ms));
                        let mgmt = mgmt(inform_url, version, None, switch, !d.dark);
                        return answer(&key, &Reply::Configure { mgmt, system: w.system.clone() }, save);
                    }
                }
            }
        }
        answer(&key, &Reply::Noop { interval_secs: INTERVAL_SECS }, save)
    }

    fn other(&mut self, new: Other) {
        let rank = |o: &Other| (o.key.is_some(), o.informs);
        self.others.retain(|o| o.mac != new.mac && new.seen_ms.saturating_sub(o.seen_ms) < OTHERS_MS);
        if self.others.len() >= MAX_OTHERS
            && let Some(i) = (0..self.others.len()).min_by_key(|&i| (rank(&self.others[i]), self.others[i].seen_ms))
        {
            // Anyone can announce any number of them.
            if rank(&self.others[i]) > rank(&new) {
                return;
            }
            self.others.remove(i);
        }
        self.others.push(new);
    }
}

/// FNV-1a over the text: tells configurations apart. The first bit: the
/// device's own address is in a tagged VLAN ([`tagged_management`]).
/// Lights that are on add nothing: the name it had before there was a choice.
fn version(inform_url: &str, system: &Cfg, dark: bool) -> String {
    let text = system.to_text();
    let hash = inform_url.bytes().chain([0]).chain(text.bytes()).chain(dark.then_some(1)).fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    cfgversion((hash >> 1 | u64::from(in_tagged(system)) << 63).to_be_bytes())
}

/// This configuration puts the device's own address in a tagged VLAN.
fn in_tagged(system: &Cfg) -> bool {
    ap::in_tagged(system) || system.get("switch.managementvlan").is_some_and(|v| v != "1")
}

/// The device runs a configuration of ours that puts its own address in a
/// tagged VLAN: the network it reports from is not its untagged one. In the
/// version, so it is known after a restart and on another router.
fn tagged_management(r: &Report) -> bool {
    r.cfgversion.len() == 16 && r.cfgversion.starts_with(['8', '9', 'a', 'b', 'c', 'd', 'e', 'f'])
}

/// By its ports: an access point has one or two.
fn is_switch(r: &Report) -> bool {
    r.ports.len() > 2
}

fn mgmt(inform_url: String, cfgversion: String, key: Option<Key>, fast_apply: bool, leds: bool) -> MgmtCfg {
    MgmtCfg { cfgversion, key, inform_url, fast_apply, leds }
}
