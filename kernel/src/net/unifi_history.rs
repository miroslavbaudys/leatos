//! Where Wi-Fi clients were (`unifi_control::history`), how busy the channels
//! were (`unifi_control::air`), and their copies on the data partition
//! (docs/unifi-devices.md §23, §28): what is to be written when.
//! `datapart` does it. All in `svc`.

use crate::{config, println, timer, wallclock};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use unifi_control::air::Air;
use unifi_control::channel::Choices;
use unifi_control::history::History;

const SAVE_MS: u64 = 3_600_000;
/// The first time after a start sooner: a new version may be tried briefly.
const FIRST_MS: u64 = 600_000;
const RETRY_MS: u64 = 300_000;
/// How often it is looked for what is too old.
const TIDY_MS: u64 = 10_000;

/// `POST /api/unifi/clients/clear`, until [`Seen::job`] does it.
static CLEAR: AtomicBool = AtomicBool::new(false);

pub fn clear() {
    CLEAR.store(true, Ordering::Relaxed);
}

pub fn clearing() -> bool {
    CLEAR.load(Ordering::Relaxed)
}

/// What [`Seen::job`] wants done on the disk.
pub enum Job {
    Save(Vec<u8>),
    Wipe,
}

#[derive(Default)]
pub struct Seen {
    pub history: History,
    /// There is a data partition with room for it.
    disk: bool,
    /// The disk holds one; it is to go.
    held: bool,
    wipe: bool,
    /// Read from the disk, until the time is known: it is in Unix time.
    waiting: Option<Vec<u8>>,
    /// Something is not on the disk yet; written from this uptime on.
    changed: bool,
    due_ms: u64,
    /// After a failure nothing before.
    retry_ms: u64,
    tidy_ms: u64,
}

impl Seen {
    pub fn note(&mut self, ap: unifi_proto::Mac, wifis: &[unifi_proto::report::Wifi], now_ms: u64) {
        self.history.note(ap, wifis, now_ms);
        self.changed = true;
    }

    /// At boot, or a data partition was made: what is known goes there.
    pub fn set_disk(&mut self, can: bool) {
        (self.disk, self.held) = (can, false);
        (self.due_ms, self.retry_ms) = (FIRST_MS, 0);
    }

    pub fn restore(&mut self, payload: Vec<u8>) {
        (self.held, self.waiting) = (true, Some(payload));
    }

    /// It is kept on the disk.
    pub fn saved(&self) -> bool {
        self.disk && config::get().unifi.history_days() > 0
    }

    /// Something to do on the disk now? `last`: before a restart, whatever
    /// is due.
    pub fn job(&mut self, last: bool) -> Option<Job> {
        let now = timer::uptime().as_millis() as u64;
        let days = config::get().unifi.history_days();
        if CLEAR.swap(false, Ordering::Relaxed) {
            self.history.clear();
            (self.waiting, self.wipe, self.changed, self.retry_ms) = (None, self.held, false, 0);
            println!("  unifi           : client history deleted");
        }
        // The Unix time of the router's start.
        let started = wallclock::now().map(|t| t.0 / 1_000_000 - now.cast_signed());
        if days == 0 {
            (self.waiting, self.wipe) = (None, self.held);
        }
        if last || now >= self.tidy_ms {
            self.tidy_ms = now + TIDY_MS;
            self.changed |= self.history.keep(days, now);
            if let Some(started) = started
                && let Some(saved) = self.waiting.take()
            {
                match self.history.load(&saved, started, now) {
                    Some(n) => println!("  unifi           : saved history of {n} Wi-Fi clients loaded ({} KiB)", saved.len().div_ceil(1024)),
                    None => println!("  unifi           : the saved client history does not read: not used"),
                }
            }
        }
        if !self.disk || !last && now < self.retry_ms {
            return None;
        }
        if self.wipe {
            return Some(Job::Wipe);
        }
        if !last && now < self.due_ms || days == 0 || self.waiting.is_some() || !self.changed {
            return None;
        }
        let saved = self.history.save(started?);
        self.changed = false;
        // All of it too old by now: nothing may stay on the disk either.
        saved.map(Job::Save).or_else(|| self.held.then_some(Job::Wipe))
    }

    pub fn job_done(&mut self, job: &Job, ok: bool) {
        let now = timer::uptime().as_millis() as u64;
        let wiped = matches!(job, Job::Wipe);
        if ok {
            self.held = !wiped;
            self.wipe &= !wiped;
            self.due_ms = now + SAVE_MS;
        } else {
            self.changed |= !wiped;
            self.retry_ms = now + RETRY_MS;
        }
    }
}

/// How busy the channels were: as [`Seen`], but nothing to delete.
#[derive(Default)]
pub struct AirLog {
    pub air: Air,
    /// The channels chosen by it, on the disk behind it.
    pub choices: Choices,
    disk: bool,
    waiting: Option<Vec<u8>>,
    changed: bool,
    due_ms: u64,
}

impl AirLog {
    pub fn note(&mut self, ap: unifi_proto::Mac, r: &unifi_proto::Report, now_ms: u64) {
        self.air.note(ap, &r.radios, &r.wifis, now_ms);
        self.changed = true;
    }

    pub fn set_disk(&mut self, can: bool) {
        (self.disk, self.due_ms) = (can, FIRST_MS);
    }

    /// The choices at once: an access point is sent its channel before the
    /// time is known.
    pub fn restore(&mut self, payload: Vec<u8>) {
        match Air::rest(&payload).and_then(Choices::load) {
            Some(c) => self.choices = c,
            None => println!("  unifi           : the saved choices of channels do not read: not used"),
        }
        self.waiting = Some(payload);
    }

    /// The saved hours are in use, or there were none.
    pub fn loaded(&self) -> bool {
        self.waiting.is_none()
    }

    /// The choices changed: to the disk now.
    pub fn soon(&mut self) {
        (self.changed, self.due_ms) = (true, 0);
    }

    pub fn saved(&self) -> bool {
        self.disk
    }

    /// To be written now? `last`: before a restart.
    pub fn job(&mut self, last: bool) -> Option<Job> {
        if !self.disk || !self.changed && self.waiting.is_none() {
            return None;
        }
        let now = timer::uptime().as_millis() as u64;
        let started = wallclock::now().map(|t| t.0 / 1_000_000 - now.cast_signed())?;
        if let Some(saved) = self.waiting.take() {
            match self.air.load(&saved, started, now) {
                Some(n) => println!("  unifi           : saved use of the channels loaded: {n} hours ({} KiB)", saved.len().div_ceil(1024)),
                None => println!("  unifi           : the saved use of the channels does not read: not used"),
            }
        }
        if !last && now < self.due_ms || !self.changed {
            return None;
        }
        self.changed = false;
        let mut payload = self.air.save(started).unwrap_or_else(|| alloc::vec![0; 2]);
        payload.extend(self.choices.save());
        Some(Job::Save(payload))
    }

    pub fn job_done(&mut self, ok: bool) {
        self.changed |= !ok;
        self.due_ms = timer::uptime().as_millis() as u64 + if ok { SAVE_MS } else { RETRY_MS };
    }
}
