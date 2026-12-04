//! Persistent log, like Linux's ramoops: the log goes into a RAM region at
//! the top of the kernel's RAM bank as it is printed, so the next kernel
//! can show what the previous one printed last: after a reboot, a fatal
//! error, an upgrade (kexec) or a hang the hardware watchdog reset, as long
//! as the RAM kept its contents: across kexec always; across a reset it
//! depends on the firmware (QEMU with SeaBIOS + Limine, OVMF, AAVMF and the
//! `-kernel` boots keeps it; the apu4's firmware zeroes all of it on a
//! reboot). Not where a
//! loader put the kernel over its place (`efi_base=random`): none then.
//!
//! - **Where:** [`SIZE`] bytes at a fixed place, 64 MiB above the start of
//!   the kernel's RAM bank (`mm::heap::pstore_spot`): every kernel on the
//!   machine finds it at the same address, a kexec never puts the next
//!   kernel there, and loaders and UEFI firmware, which allocate from the
//!   top of RAM, leave it alone. Kept out of the heap and of the normal
//!   mapping; mapped
//!   uncached (`mm::mmu::map_device`), so a reset loses nothing that sat
//!   in a cache. Accessed only aligned (Device memory on aarch64).
//! - **Format:** a header (magic, version, ring size, boot number, bytes
//!   written, how the boot ended, where the fatal report starts, build) and
//!   a byte ring of log text, stamped with the uptime like the RAM log.
//!   Bytes go in first, the count after them, so a reset in between loses
//!   only the last write. No checksum over the text: a ring that firmware
//!   overwrote shows as garbled, and is refused when mostly so.
//! - **When:** [`init`] after `upgrade::boot` (the boot partition's kernel,
//!   when it enters a stored kernel, must leave the previous log alone):
//!   the previous boot's log is read into the heap ([`previous`]), the ring
//!   starts afresh with what boot printed so far (`console`'s boot log), and
//!   every later log line follows (`console::_print`; CLI output stays out).
//!   [`end`] records how the boot ends: reboot, power off, upgrade, fatal.
//!   `pstore=0` turns it off (the region is then heap).

use crate::mmio::Region;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use spin::{Mutex, Once};

/// Bytes of RAM the persistent log takes.
pub const SIZE: usize = 128 * 1024;
const HDR: usize = 128;
const RING: usize = SIZE - HDR;
const MAGIC: u64 = u64::from_le_bytes(*b"LEATPLOG");
const VERSION: u32 = 1;

// Header offsets (bytes).
const O_MAGIC: usize = 0;
const O_VERSION: usize = 8;
const O_RING: usize = 12;
const O_SEQ: usize = 16;
const O_HEAD: usize = 24;
const O_END: usize = 32;
const O_CHECK: usize = 40;
/// Bytes written when the fatal report started, plus one (0 = none).
const O_FATAL: usize = 48;
const O_BUILD: usize = 64;
const BUILD_LEN: usize = 16;

/// How a boot ended, as [`end`] records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Nothing recorded: reset by the hardware watchdog, the reset button,
    /// firmware, or a fatal path that could not write.
    Unrecorded = 0,
    Reboot = 1,
    PowerOff = 2,
    /// An upgrade: kexec into the next kernel.
    Upgrade = 3,
    /// A fatal report (panic, exception, watchdog) and a reset.
    Fatal = 4,
}

impl End {
    fn from_u32(v: u32) -> Self {
        match v {
            1 => End::Reboot,
            2 => End::PowerOff,
            3 => End::Upgrade,
            4 => End::Fatal,
            _ => End::Unrecorded,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            End::Unrecorded => "not recorded (hardware watchdog, reset button or firmware)",
            End::Reboot => "reboot",
            End::PowerOff => "power off",
            End::Upgrade => "upgrade (kexec)",
            End::Fatal => "fatal error",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            End::Unrecorded => "unrecorded",
            End::Reboot => "reboot",
            End::PowerOff => "poweroff",
            End::Upgrade => "upgrade",
            End::Fatal => "fatal",
        }
    }
}

/// The previous boot's log.
pub struct Prev {
    /// Its boot number (counted while the region stays valid).
    pub seq: u64,
    pub build: String,
    pub end: End,
    /// Bytes it wrote; more than the ring holds means the oldest are gone.
    pub written: u64,
    /// The first line of its fatal report, if it had one.
    pub fatal: Option<String>,
    pub text: String,
}

/// What [`init`] found.
pub enum Found {
    /// `pstore=0`.
    Off,
    /// No region: its place is taken (or not initialised yet).
    NoRoom,
    /// The region holds no valid log: power-on, or the firmware cleared or
    /// overwrote it. Why, with what the region holds instead ([`diagnose`]).
    Nothing(String),
    Prev(Prev),
}

struct Store {
    r: Region,
    head: u64,
    line_start: bool,
    fatal_marked: bool,
}

static STORE: Mutex<Option<Store>> = Mutex::new(None);
static FOUND: Once<Found> = Once::new();

/// What the previous boot left ([`Found::NoRoom`] before [`init`]).
pub fn previous() -> &'static Found {
    static NO_ROOM: Found = Found::NoRoom;
    FOUND.get().unwrap_or(&NO_ROOM)
}

fn check(seq: u64) -> u64 {
    MAGIC ^ seq.rotate_left(17) ^ (((RING as u64) << 32) | VERSION as u64)
}

/// Read the previous boot's log, start this boot's, and copy `boot` (what
/// boot printed so far, stamped; `mid_line`: it ends inside a line) into
/// it. After `mm::mmu::init` and `upgrade::boot`.
pub fn init(info: &crate::platform::BootInfo, boot: &[u8], mid_line: bool) {
    if crate::config::pstore_off() {
        FOUND.call_once(|| Found::Off);
        crate::println!("  pstore          : off (pstore=0)");
        return;
    }
    let Some((at, len)) = crate::mm::heap::pstore_area(info) else {
        FOUND.call_once(|| Found::NoRoom);
        crate::println!("  pstore          : none (its place in RAM is taken: kernel, module or firmware data)");
        return;
    };
    debug_assert_eq!(len, SIZE);
    crate::mm::mmu::map_device(at, at + SIZE);
    // SAFETY: [at, at + SIZE) is RAM kept out of the heap, the staging area
    // and the kernel's normal mapping (`mm::heap::regions`), mapped as
    // Device memory just above, and owned by this Region alone for the
    // kernel's lifetime (`init` runs once: `FOUND`).
    let mut r = unsafe { Region::new(at, SIZE) };
    let found = read_prev(&mut r);
    let seq = match &found {
        Found::Prev(p) => p.seq + 1,
        _ => 1,
    };
    // A new header: the count first at zero, the magic last.
    r.write64(O_MAGIC, 0);
    r.write64(O_HEAD, 0);
    r.write32(O_VERSION, VERSION);
    r.write32(O_RING, RING as u32);
    r.write64(O_SEQ, seq);
    r.write32(O_END, End::Unrecorded as u32);
    r.write64(O_FATAL, 0);
    r.write64(O_CHECK, check(seq));
    let mut build = [0u8; BUILD_LEN];
    let b = env!("LEATOS_BUILD").as_bytes();
    let n = b.len().min(BUILD_LEN);
    build[..n].copy_from_slice(&b[..n]);
    for (i, w) in build.chunks(4).enumerate() {
        r.write32(O_BUILD + 4 * i, u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    }
    r.write64(O_MAGIC, MAGIC);
    let mut s = Store { r, head: 0, line_start: true, fatal_marked: false };
    s.put(boot);
    s.line_start = !mid_line;
    s.publish();
    *STORE.lock() = Some(s);
    // The boot lines (they go into the new log too).
    match &found {
        Found::Prev(p) => {
            crate::println!(
                "  pstore          : {} KiB at {at:#x}; previous boot #{} (build {}) ended: {}, {} KiB of log (CLI: log prev)",
                SIZE >> 10,
                p.seq,
                p.build,
                p.end.text(),
                p.written.min(RING as u64) >> 10,
            );
            if let Some(f) = &p.fatal {
                crate::println!("  pstore          : previous boot's fatal report: {f}");
            }
        }
        Found::Nothing(why) => {
            crate::println!("  pstore          : {} KiB at {at:#x}; no previous log ({why})", SIZE >> 10);
        }
        Found::Off | Found::NoRoom => {}
    }
    FOUND.call_once(|| found);
}

fn read_prev(r: &mut Region) -> Found {
    if r.read64(O_MAGIC) != MAGIC {
        return Found::Nothing(diagnose(r, "no header"));
    }
    let seq = r.read64(O_SEQ);
    if r.read32(O_VERSION) != VERSION
        || r.read32(O_RING) != RING as u32
        || r.read64(O_CHECK) != check(seq)
    {
        return Found::Nothing(diagnose(r, "a header this kernel does not know"));
    }
    let head = r.read64(O_HEAD);
    let fatal = r.read64(O_FATAL);
    let mut end = End::from_u32(r.read32(O_END));
    if end == End::Unrecorded && fatal != 0 {
        end = End::Fatal; // died in the report, before recording the end
    }
    let mut build = Vec::with_capacity(BUILD_LEN);
    for i in 0..BUILD_LEN / 4 {
        build.extend_from_slice(&r.read32(O_BUILD + 4 * i).to_le_bytes());
    }
    let build = String::from_utf8_lossy(&build).trim_end_matches('\0').into();
    // The ring in write order: the oldest byte kept first.
    let mut ring = Vec::with_capacity(RING);
    for i in 0..RING / 4 {
        ring.extend_from_slice(&r.read32(HDR + 4 * i).to_le_bytes());
    }
    let kept = head.min(RING as u64) as usize;
    let first = head - kept as u64; // the oldest byte's number
    let mut bytes = Vec::with_capacity(kept);
    let start = (first % RING as u64) as usize;
    for i in 0..kept {
        bytes.push(ring[(start + i) % RING]);
    }
    // The fatal report's first line, if it is still in the ring.
    let fatal_line = (fatal > first && fatal <= head).then(|| {
        let from = (fatal - 1 - first) as usize;
        // Its first line with text, without the stamp.
        bytes[from..]
            .split(|&b| b == b'\n')
            .map(|l| {
                let l = String::from_utf8_lossy(l);
                String::from(l.split_once("] ").map_or(&*l, |(_, t)| t).trim())
            })
            .find(|l| !l.is_empty())
            .unwrap_or_default()
    });
    // A ring that wrapped starts inside a line: drop it.
    let from = if head > RING as u64 {
        bytes.iter().position(|&b| b == b'\n').map_or(bytes.len(), |p| p + 1)
    } else {
        0
    };
    let mut garbled = 0usize;
    for b in &mut bytes[from..] {
        if (*b < 0x20 && *b != b'\n' && *b != b'\t') || *b == 0x7f {
            *b = b'?';
            garbled += 1;
        }
    }
    let text = String::from_utf8_lossy(&bytes[from..]).into_owned();
    if kept > 0 && garbled * 8 > kept {
        return Found::Nothing("the log there is garbled: overwritten".into());
    }
    Found::Prev(Prev { seq, build, end, written: head, fatal: fatal_line, text })
}

/// What the region holds when it has no valid log: whether the firmware
/// cleared it (zeros), the RAM lost its contents (random bytes), or
/// something overwrote the header but left log text behind. Byte shares of
/// the ring's first 4 KiB (where a previous boot's first lines would be)
/// and of the whole region, and the header's first 16 bytes.
fn diagnose(r: &mut Region, what: &str) -> String {
    #[derive(Default)]
    struct Count {
        zero: usize,
        ff: usize,
        text: usize,
        all: usize,
    }
    impl Count {
        fn add(&mut self, b: u8) {
            self.all += 1;
            match b {
                0 => self.zero += 1,
                0xff => self.ff += 1,
                b'\n' | b'\t' | 0x20..=0x7e => self.text += 1,
                _ => {}
            }
        }
    }
    let mut head = Count::default();
    let mut whole = Count::default();
    for i in 0..SIZE / 4 {
        let in_head = (HDR..HDR + 4096).contains(&(4 * i));
        for b in r.read32(4 * i).to_le_bytes() {
            whole.add(b);
            if in_head {
                head.add(b);
            }
        }
    }
    let pct = |n: usize, of: usize| n * 100 / of.max(1);
    let verdict = if pct(whole.zero, whole.all) >= 99 {
        "all zeros: cleared (firmware) or power-on"
    } else if pct(whole.ff, whole.all) >= 99 {
        "all 0xff: cleared (firmware) or power-on"
    } else if pct(head.text, head.all) >= 90 {
        "log text without its header: partly overwritten"
    } else {
        "random bytes: the RAM lost its contents, or overwritten"
    };
    let mut hdr = String::new();
    for i in 0..4 {
        for b in r.read32(4 * i).to_le_bytes() {
            let _ = fmt::Write::write_fmt(&mut hdr, format_args!("{b:02x}"));
        }
    }
    alloc::format!(
        "{what}; {verdict}: first 4 KiB {}% zero {}% text {}% 0xff, all {}% zero {}% text {}% 0xff, header {hdr}",
        pct(head.zero, head.all),
        pct(head.text, head.all),
        pct(head.ff, head.all),
        pct(whole.zero, whole.all),
        pct(whole.text, whole.all),
        pct(whole.ff, whole.all),
    )
}

impl Store {
    /// Append `bytes` to the ring (aligned 32-bit writes where possible).
    fn put(&mut self, bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            let pos = (self.head % RING as u64) as usize;
            if pos.is_multiple_of(4) && bytes.len() - i >= 4 {
                let w = [bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]];
                self.r.write32(HDR + pos, u32::from_le_bytes(w));
                i += 4;
                self.head += 4;
            } else {
                self.r.write8(HDR + pos, bytes[i]);
                i += 1;
                self.head += 1;
            }
        }
    }

    /// Make what [`Self::put`] wrote count (after the bytes).
    fn publish(&mut self) {
        self.r.write64(O_HEAD, self.head);
    }
}

/// Collects a print's bytes (stamping lines) and writes them in chunks.
struct Writer<'a> {
    s: &'a mut Store,
    buf: [u8; 128],
    n: usize,
}

impl Writer<'_> {
    fn push(&mut self, b: u8) {
        if self.n == self.buf.len() {
            self.flush();
        }
        self.buf[self.n] = b;
        self.n += 1;
    }

    fn flush(&mut self) {
        let n = core::mem::take(&mut self.n);
        self.s.put(&self.buf[..n]);
    }
}

impl fmt::Write for Writer<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for &b in text.as_bytes() {
            if b == b'\r' {
                continue;
            }
            if self.s.line_start {
                let stamp = crate::console::Stamp::now();
                for &c in stamp.bytes() {
                    self.push(c);
                }
                self.s.line_start = false;
            }
            self.push(b);
            if b == b'\n' {
                self.s.line_start = true;
            }
        }
        Ok(())
    }
}

fn write_into(s: &mut Store, args: fmt::Arguments, fatal: bool) {
    if fatal && !s.fatal_marked {
        s.fatal_marked = true;
        s.r.write64(O_FATAL, s.head + 1);
    }
    let mut w = Writer { s, buf: [0; 128], n: 0 };
    let _ = fmt::Write::write_fmt(&mut w, args);
    w.flush();
    w.s.publish();
}

/// A log line (thread context, `console::_print`).
pub fn write(args: fmt::Arguments) {
    if let Some(s) = STORE.lock().as_mut() {
        write_into(s, args, false);
    }
}

/// A fatal report's line: never waits, allocates nothing.
pub fn write_fatal(args: fmt::Arguments) {
    if let Some(mut g) = STORE.try_lock()
        && let Some(s) = g.as_mut()
    {
        write_into(s, args, true);
    }
}

/// Record how this boot ends (just before it does). Never waits: fatal
/// paths call it too.
pub fn end(how: End) {
    if let Some(mut g) = STORE.try_lock()
        && let Some(s) = g.as_mut()
    {
        s.r.write32(O_END, how as u32);
    }
}

/// One line about the previous boot (CLI `status`, `log prev`'s header).
pub fn summary() -> String {
    match previous() {
        Found::Off => "off (pstore=0)".into(),
        Found::NoRoom => "none (its place in RAM is taken)".into(),
        Found::Nothing(why) => alloc::format!("no previous log ({why})"),
        Found::Prev(p) => alloc::format!(
            "boot #{} (build {}) ended: {}{}",
            p.seq,
            p.build,
            p.end.text(),
            if p.written > RING as u64 { "; its oldest lines are gone" } else { "" }
        ),
    }
}
