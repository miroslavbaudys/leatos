//! `print!` / `println!` (thread context) and `fatal_println!` (panic and
//! fatal-exception paths) on top of the arch console backend, plus the
//! serial CLI's side of the console:
//!
//! - **Input line**: the CLI tells the console what it has on the current
//!   line (prompt + typed text, [`prompt`] / [`echo`]). Other output (log
//!   lines from any core) first erases that line (`\r` + `ESC [K`), then
//!   redraws it once the output ends with a newline, so log messages never
//!   land in the middle of what is being typed.
//! - **Receive ring**: the UART's RX interrupt drains the hardware FIFO
//!   (16 bytes on a 16550, 1.4 ms at 115200 baud) into a lock-free ring
//!   ([`rx_push`]); the CLI reads it with [`read_byte`]. Without an
//!   interrupt, [`poll_rx`] drains the FIFO from thread context. The
//!   screen's keyboard (`arch::kbd`, [`init_kbd`]) types into the same
//!   ring, with its own interrupt and the same event.
//! - **Logs** (like Linux's dmesg): from the first line of `kmain` until
//!   the CLI is ready, output is also kept in the boot log (a fixed 32 KiB
//!   buffer: works before the heap); after that in the 64 KiB runtime log,
//!   and only there unless `log=console`. Both stamp lines with the
//!   uptime. Fatal reports go into them too, without waiting or allocating.
//!   Every log line also goes to the persistent log (`pstore`), which the
//!   next boot shows.

use alloc::collections::VecDeque;
use alloc::string::String;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

struct Console {
    fatal: bool,
    last: u8,
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.fatal {
            crate::arch::console::emergency_write_str(s);
            crate::drivers::screen::emergency_write(s);
        } else {
            crate::arch::console::write_str(s);
            crate::drivers::screen::write(s);
        }
        if let Some(&b) = s.as_bytes().last() {
            self.last = b;
        }
        Ok(())
    }
}

/// The CLI's line at the cursor.
struct InputLine {
    /// What the CLI has on the current line (prompt + typed text); `None`
    /// while the cursor is at the start of a line the CLI does not own.
    text: Option<String>,
    /// `text` is on the screen right now (false after other output left
    /// the cursor in the middle of its own line).
    shown: bool,
}

/// Serialises normal output (all cores) and guards the input line. Never
/// taken in IRQ context; the fatal path bypasses it.
static OUT: Mutex<InputLine> = Mutex::new(InputLine {
    text: None,
    shown: false,
});

const ERASE_LINE: &str = "\r\x1b[K";

fn raw(s: &str) {
    crate::arch::console::write_str(s);
    crate::drivers::screen::write(s);
}

// ---- boot log -----------------------------------------------------------

/// Bytes of boot log kept (the first ones: later lines are counted, not kept).
const BOOT_LOG_SIZE: usize = 32 * 1024;

/// Everything printed from the first line of `kmain` until the CLI is
/// ready ([`boot_done`]), with uptime stamps: the boot log (CLI `log boot`,
/// `GET /api/log/boot`). A fixed buffer, so it works before the heap and
/// on fatal paths; all fields start zero (`.bss`).
struct BootLog {
    buf: [u8; BOOT_LOG_SIZE],
    len: usize,
    /// The last byte kept did not end a line.
    mid_line: bool,
    /// The buffer filled up: later lines are only counted.
    full: bool,
    dropped_lines: u64,
    /// No more capture: boot is over, or `bootlog=0`.
    closed: bool,
    /// `bootlog=0`.
    off: bool,
    /// Uptime when boot ended ([`boot_done`]), in ms.
    took_ms: u64,
}

static BOOT: Mutex<BootLog> = Mutex::new(BootLog {
    buf: [0; BOOT_LOG_SIZE],
    len: 0,
    mid_line: false,
    full: false,
    dropped_lines: 0,
    closed: false,
    off: false,
    took_ms: 0,
});
/// [`boot_done`] ran: log output goes to the runtime log ([`LOG`]).
static BOOT_OVER: AtomicBool = AtomicBool::new(false);

/// `[    12.345] ` for the line starting now, formatted without the heap
/// (also `pstore`'s).
pub struct Stamp {
    buf: [u8; 32],
    len: usize,
}

impl Stamp {
    pub fn now() -> Self {
        let mut s = Stamp { buf: [0; 32], len: 0 };
        let t = crate::timer::uptime();
        let _ = fmt::Write::write_fmt(
            &mut s,
            format_args!("[{:6}.{:03}] ", t.as_secs(), t.subsec_millis()),
        );
        s
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for Stamp {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        let end = self.len + b.len();
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(b);
        self.len = end;
        Ok(())
    }
}

impl BootLog {
    fn push(&mut self, b: u8) -> bool {
        if self.len == BOOT_LOG_SIZE {
            return false;
        }
        self.buf[self.len] = b;
        self.len += 1;
        true
    }

    /// Out of room: drop the partial line, count lines from here on.
    fn fill_up(&mut self) {
        self.len = self.buf[..self.len].iter().rposition(|&c| c == b'\n').map_or(0, |p| p + 1);
        self.full = true;
    }
}

impl fmt::Write for BootLog {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.closed {
            return Ok(());
        }
        for &b in s.as_bytes() {
            if b == b'\r' {
                continue;
            }
            if self.full {
                if b == b'\n' {
                    self.dropped_lines += 1;
                }
                continue;
            }
            if !self.mid_line {
                let stamp = Stamp::now();
                if !stamp.bytes().iter().all(|&c| self.push(c)) {
                    self.fill_up();
                    if b == b'\n' {
                        self.dropped_lines += 1;
                    }
                    continue;
                }
                self.mid_line = true;
            }
            if !self.push(b) {
                self.fill_up();
                if b == b'\n' {
                    self.dropped_lines += 1;
                }
                continue;
            }
            if b == b'\n' {
                self.mid_line = false;
            }
        }
        Ok(())
    }
}

/// Boot argument `bootlog=0` (right after `config::init`): empty the boot
/// log and capture nothing more (the negative control of `cli-test.sh`'s
/// boot log checks).
pub fn boot_log_off() {
    let mut b = BOOT.lock();
    b.len = 0;
    b.closed = true;
    b.off = true;
}

/// The boot log as [`boot_log`] returns it.
pub struct BootLogView {
    pub text: String,
    /// Lines that did not fit.
    pub dropped_lines: u64,
    /// `bootlog=0`.
    pub off: bool,
    /// Boot is over (the CLI is ready): how long it took, in ms.
    pub took_ms: Option<u64>,
}

pub fn boot_log() -> BootLogView {
    let b = BOOT.lock();
    BootLogView {
        text: String::from_utf8_lossy(&b.buf[..b.len]).into_owned(),
        dropped_lines: b.dropped_lines,
        off: b.off,
        took_ms: BOOT_OVER.load(Ordering::Acquire).then_some(b.took_ms),
    }
}

/// What the boot log holds so far, and whether it ends inside a line
/// (`pstore::init` starts the persistent log with it).
pub fn boot_snapshot() -> (alloc::vec::Vec<u8>, bool) {
    let b = BOOT.lock();
    (b.buf[..b.len].to_vec(), b.mid_line)
}

/// How long boot took (to the CLI ready), once it is over.
pub fn boot_took_ms() -> Option<u64> {
    BOOT_OVER.load(Ordering::Acquire).then(|| BOOT.lock().took_ms)
}

// ---- RAM log ------------------------------------------------------------

/// Bytes of log text kept (oldest whole lines go first).
const LOG_SIZE: usize = 64 * 1024;

/// The runtime log: what is printed after boot. Never grows past its
/// first allocation (room is made before each byte), so fatal paths can
/// write to it.
struct RamLog {
    buf: VecDeque<u8>,
    /// The next byte starts a line (gets a timestamp).
    line_start: bool,
    dropped_lines: u64,
    /// Where the fatal report starts (`fatal_println!` writes it here too;
    /// [`fatal_dump_log`] shows only what came before it).
    fatal_from: Option<usize>,
    /// Bytes pushed since boot: `buf` holds the last `buf.len()` of them
    /// (the data partition's log follows it, [`log_since`]).
    total: u64,
}

impl RamLog {
    fn push(&mut self, b: u8) {
        while self.buf.len() >= LOG_SIZE {
            // Drop the oldest line.
            let mut n = 0;
            while let Some(c) = self.buf.pop_front() {
                n += 1;
                if c == b'\n' {
                    break;
                }
            }
            self.fatal_from = self.fatal_from.map(|f| f.saturating_sub(n));
            self.dropped_lines += 1;
        }
        self.buf.push_back(b);
        self.total += 1;
        LOG_TOTAL.store(self.total, Ordering::Relaxed);
    }
}

/// [`RamLog::total`], readable without the lock.
static LOG_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Bytes logged since boot (after the boot log): what [`log_since`] counts.
pub fn log_total() -> u64 {
    LOG_TOTAL.load(Ordering::Relaxed)
}

/// Boot is over: the boot log is complete ([`boot_snapshot`]).
pub fn boot_over() -> bool {
    BOOT_OVER.load(Ordering::Acquire)
}

/// The RAM log's bytes from position `from` (counted as [`log_total`]) on,
/// at most `max` of them, ending at a line's end unless `partial` (then a
/// line in progress comes too). Returns the bytes, the position after
/// them, and how many bytes before them the log no longer held (dropped
/// to make room, or cleared).
pub fn log_since(from: u64, max: usize, partial: bool) -> (alloc::vec::Vec<u8>, u64, u64) {
    let guard = LOG.lock();
    let Some(log) = guard.as_ref() else { return (alloc::vec::Vec::new(), from, 0) };
    let oldest = log.total - log.buf.len() as u64;
    let (start, lost) = if from < oldest { (oldest, oldest - from) } else { (from.min(log.total), 0) };
    let skip = (start - oldest) as usize;
    let avail = log.buf.len() - skip;
    let mut take = avail.min(max);
    if !(partial && take == avail) {
        // Whole lines only (a single line longer than `max` is cut).
        let end = (0..take).rev().find(|&i| log.buf[skip + i] == b'\n').map(|i| i + 1);
        take = match end {
            Some(e) => e,
            None if take == max => take,
            None => 0,
        };
    }
    let bytes = log.buf.range(skip..skip + take).copied().collect();
    (bytes, start + take as u64, lost)
}

/// Created by [`boot_done`]: log output goes here.
static LOG: Mutex<Option<RamLog>> = Mutex::new(None);
/// Log output stays off the UART ([`boot_done`] without `log=console`).
static TO_RAM: AtomicBool = AtomicBool::new(false);
/// Cores currently printing CLI output ([`cli_output`]): that goes to the
/// UART and not into the log. Cooperative tasks: nothing else runs on the
/// core in the meantime.
static CLI_CORE: [AtomicBool; crate::smp::MAX_CORES] =
    [const { AtomicBool::new(false) }; crate::smp::MAX_CORES];

struct LogWriter<'a>(&'a mut RamLog);

impl fmt::Write for LogWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let log = &mut *self.0;
        for &b in s.as_bytes() {
            if b == b'\r' {
                continue;
            }
            if log.line_start {
                log.line_start = false;
                let stamp = Stamp::now();
                for &c in stamp.bytes() {
                    log.push(c);
                }
            }
            log.push(b);
            log.line_start = b == b'\n';
        }
        Ok(())
    }
}

/// End of boot (the CLI is ready): the boot log closes, log output goes to
/// the runtime log from now on, and with `to_ram` no longer to the UART
/// (the serial console stays free for the CLI). CLI output, panics and
/// fatal reports still go to the UART.
pub fn boot_done(to_ram: bool) {
    {
        let mut b = BOOT.lock();
        b.closed = true;
        b.took_ms = crate::timer::uptime().as_millis() as u64;
    }
    *LOG.lock() = Some(RamLog {
        buf: VecDeque::with_capacity(LOG_SIZE),
        line_start: true,
        dropped_lines: 0,
        fatal_from: None,
        total: 0,
    });
    TO_RAM.store(to_ram, Ordering::Release);
    BOOT_OVER.store(true, Ordering::Release);
}

/// Is log output kept off the UART (in RAM only)?
pub fn logging_to_ram() -> bool {
    TO_RAM.load(Ordering::Acquire)
}

/// Run `f` with this core's output going to the UART (the CLI's command
/// output).
pub fn cli_output<R>(f: impl FnOnce() -> R) -> R {
    let core = crate::smp::current();
    let was = CLI_CORE[core].swap(true, Ordering::Relaxed);
    let r = f();
    CLI_CORE[core].store(was, Ordering::Relaxed);
    r
}

/// Run `f` with this core's output going to the log, inside a CLI
/// command (`log mark`).
pub fn cli_output_off<R>(f: impl FnOnce() -> R) -> R {
    let core = crate::smp::current();
    let was = CLI_CORE[core].swap(false, Ordering::Relaxed);
    let r = f();
    CLI_CORE[core].store(was, Ordering::Relaxed);
    r
}

/// The RAM log's last lines that fit in `max_bytes` (at most `lines` of
/// them, all if `None`), and the count of lines dropped so far.
pub fn log_tail(lines: Option<usize>, max_bytes: usize) -> (String, u64) {
    let guard = LOG.lock();
    let Some(log) = guard.as_ref() else {
        return (String::new(), 0);
    };
    (tail_of(&log.buf, lines, max_bytes), log.dropped_lines)
}

fn tail_of(buf: &VecDeque<u8>, lines: Option<usize>, max_bytes: usize) -> String {
    let mut start = buf.len();
    let mut n = 0;
    // Walk back over whole lines (a trailing partial line counts as one).
    let mut i = buf.len();
    while i > 0 {
        let mut j = i - 1;
        while j > 0 && buf[j - 1] != b'\n' {
            j -= 1;
        }
        if buf.len() - j > max_bytes || lines.is_some_and(|l| n >= l) {
            break;
        }
        start = j;
        n += 1;
        i = j;
    }
    let bytes: alloc::vec::Vec<u8> = buf.range(start..).copied().collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Empty the RAM log.
pub fn log_clear() {
    if let Some(log) = LOG.lock().as_mut() {
        log.buf.clear();
        log.line_start = true;
        log.fatal_from = None;
    }
}

/// Fatal paths: the RAM log's last lines on the console (what led up to
/// the crash). Takes no lock it could wait for.
pub fn fatal_dump_log() {
    if !logging_to_ram() {
        return;
    }
    let Some(guard) = LOG.try_lock() else {
        crate::arch::console::emergency_write_str("!!! (RAM log busy)\n");
        return;
    };
    let Some(log) = guard.as_ref() else { return };
    crate::arch::console::emergency_write_str("!!! last log lines:\n");
    // Up to the fatal report: it is on the console already.
    let end = log.fatal_from.unwrap_or(log.buf.len()).min(log.buf.len());
    let (a, b) = log.buf.as_slices();
    let (a, b) = if end <= a.len() { (&a[..end], &b[..0]) } else { (a, &b[..end - a.len()]) };
    let total = a.len() + b.len();
    // About the last 2 KiB, from a line start.
    let mut skip = total.saturating_sub(2048);
    while skip > 0 && skip < total && log.buf[skip - 1] != b'\n' {
        skip += 1;
    }
    for part in [a, b] {
        let s = skip.min(part.len());
        skip -= s;
        for chunk in part[s..].utf8_chunks() {
            crate::arch::console::emergency_write_str(chunk.valid());
        }
    }
    if end > 0 && log.buf[end - 1] != b'\n' {
        crate::arch::console::emergency_write_str("\n");
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments, fatal: bool) {
    if fatal {
        let _ = fmt::Write::write_fmt(&mut Console { fatal, last: 0 }, args);
        crate::pstore::write_fatal(args);
        // Into the log too (the report must not wait for a lock, and
        // allocates nothing: both logs write into memory they have).
        if let Some(mut guard) = LOG.try_lock() {
            if let Some(log) = guard.as_mut() {
                log.fatal_from.get_or_insert(log.buf.len());
                let _ = fmt::Write::write_fmt(&mut LogWriter(log), args);
                return;
            }
        } else {
            return;
        }
        if let Some(mut boot) = BOOT.try_lock() {
            let _ = fmt::Write::write_fmt(&mut *boot, args);
        }
        return;
    }
    let booting = !BOOT_OVER.load(Ordering::Acquire);
    let cli = !booting && CLI_CORE[crate::smp::current()].load(Ordering::Relaxed);
    if !cli {
        // Every log line also goes to the persistent log.
        crate::pstore::write(args);
    }
    if booting {
        // Boot: into the boot log and on the console.
        let _ = fmt::Write::write_fmt(&mut *BOOT.lock(), args);
    } else if !cli {
        if let Some(log) = LOG.lock().as_mut() {
            let _ = fmt::Write::write_fmt(&mut LogWriter(log), args);
        }
        if TO_RAM.load(Ordering::Acquire) {
            return;
        }
    }
    let mut line = OUT.lock();
    if line.shown {
        raw(ERASE_LINE);
        line.shown = false;
    }
    let mut c = Console { fatal, last: 0 };
    let _ = fmt::Write::write_fmt(&mut c, args);
    if c.last == b'\n'
        && let Some(t) = &line.text
    {
        raw(t);
        line.shown = true;
    }
}

/// The CLI starts a new line with `text` (its prompt), at the start of a line.
pub fn prompt(text: &str) {
    let mut line = OUT.lock();
    raw(text);
    line.text = Some(String::from(text));
    line.shown = true;
}

/// The CLI echoes `bytes`; afterwards its line reads `now`. Echo ending in
/// a newline (Enter, Ctrl-C) ends the CLI's line.
pub fn echo(bytes: &str, now: &str) {
    let mut line = OUT.lock();
    if line.text.is_some() && !line.shown {
        // Other output left the cursor mid-line: start afresh.
        raw("\n");
        raw(now);
    } else {
        raw(bytes);
    }
    if bytes.ends_with('\n') {
        line.text = None;
        line.shown = false;
    } else {
        line.text = Some(String::from(now));
        line.shown = true;
    }
}

/// Print to the console. Thread context only (never in IRQ handlers).
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::console::_print(format_args!($($arg)*), false) };
}

#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { $crate::print!("{}\n", format_args!($($arg)*)) };
}

/// Print on a fatal path: takes the console even if it is held.
#[macro_export]
macro_rules! fatal_println {
    ($($arg:tt)*) => {
        $crate::console::_print(format_args!("{}\n", format_args!($($arg)*)), true)
    };
}

// ---- receive ring -------------------------------------------------------

const RX_SIZE: usize = 4096;
/// Producers: the UART and the PS/2 keyboard, each under its own lock and
/// maybe on two cores at once, so one at a time ([`RX_PUSH`]). Single consumer: the CLI ([`read_byte`]).
static RX_BUF: [AtomicU8; RX_SIZE] = [const { AtomicU8::new(0) }; RX_SIZE];
static RX_PUSH: spin::Mutex<()> = spin::Mutex::new(());
/// Bytes written / read so far (wrapping; index = value % RX_SIZE).
static RX_HEAD: AtomicUsize = AtomicUsize::new(0);
static RX_TAIL: AtomicUsize = AtomicUsize::new(0);
static RX_DROPPED: AtomicU64 = AtomicU64::new(0);
static RX_IRQ: AtomicBool = AtomicBool::new(false);
static RX_EVENT: spin::Once<&'static crate::irq::IrqEvent> = spin::Once::new();

/// Store a received byte. A full ring drops it. Interrupts are masked: in
/// the handlers, and by the drains in thread context.
pub fn rx_push(b: u8) {
    let _one = RX_PUSH.lock();
    let head = RX_HEAD.load(Ordering::Relaxed);
    if head.wrapping_sub(RX_TAIL.load(Ordering::Acquire)) >= RX_SIZE {
        RX_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    RX_BUF[head % RX_SIZE].store(b, Ordering::Relaxed);
    RX_HEAD.store(head.wrapping_add(1), Ordering::Release);
}

/// The next received byte, if any (the CLI, thread context).
pub fn read_byte() -> Option<u8> {
    let tail = RX_TAIL.load(Ordering::Relaxed);
    if tail == RX_HEAD.load(Ordering::Acquire) {
        return None;
    }
    let b = RX_BUF[tail % RX_SIZE].load(Ordering::Relaxed);
    RX_TAIL.store(tail.wrapping_add(1), Ordering::Release);
    Some(b)
}

/// Received bytes not read yet.
pub fn rx_pending() -> bool {
    RX_TAIL.load(Ordering::Relaxed) != RX_HEAD.load(Ordering::Acquire)
}

/// Bytes lost to a full ring (or a hardware FIFO overrun seen by the backend).
pub fn rx_dropped() -> u64 {
    RX_DROPPED.load(Ordering::Relaxed)
}

/// The backend saw a FIFO overrun (IRQ-safe).
pub fn rx_overrun() {
    RX_DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Drain the hardware FIFO from thread context: the fallback without an
/// RX interrupt (and a safety net with one). Returns the bytes taken.
pub fn poll_rx() -> usize {
    crate::arch::console::rx_drain_thread(rx_push) + crate::arch::kbd::drain_thread(rx_push)
}

/// Is the RX interrupt in use?
pub fn rx_irq() -> bool {
    RX_IRQ.load(Ordering::Relaxed)
}

/// Signalled when bytes arrive through the RX interrupt (the CLI's task
/// waits on it).
pub fn rx_event() -> Option<&'static crate::irq::IrqEvent> {
    RX_EVENT.get().copied()
}

fn rx_irq_action(_intid: u32) {
    crate::arch::console::rx_drain_irq(rx_push);
}

fn kbd_irq_action(_intid: u32) {
    crate::arch::kbd::drain_irq(rx_push);
}

/// The screen's keyboard (after [`init_rx`]): typed bytes go into the
/// receive ring, its interrupt signals the same event. Boot argument
/// `kbd=0` leaves the controller alone.
pub fn init_kbd(info: &crate::platform::BootInfo) {
    if crate::config::kbd_off() {
        crate::println!("  keyboard        : off (kbd=0)");
        return;
    }
    if !crate::arch::kbd::init() {
        return; // no controller (aarch64, the apu4): nothing to say
    }
    let Some((intid, trigger)) = crate::arch::kbd::irq_setup(info) else {
        crate::println!("  keyboard        : PS/2, polled (no interrupt)");
        return;
    };
    let ev = *RX_EVENT.call_once(crate::irq::new_event);
    crate::irq::register(intid, kbd_irq_action, ev);
    crate::arch::irqchip::enable(intid, trigger);
    crate::arch::kbd::irq_enable();
    crate::println!("  keyboard        : PS/2, interrupt {intid} (US layout, into the CLI)");
}

/// Route the UART's receive interrupt (after `irqchip::init`), if the
/// platform describes one.
pub fn init_rx(info: &crate::platform::BootInfo) {
    let Some((intid, trigger)) = crate::arch::console::rx_irq_setup(info) else {
        crate::println!("  console rx      : polled (no interrupt)");
        return;
    };
    let ev = crate::irq::new_event();
    RX_EVENT.call_once(|| ev);
    crate::irq::register(intid, rx_irq_action, ev);
    crate::arch::irqchip::enable(intid, trigger);
    crate::arch::console::rx_irq_enable();
    RX_IRQ.store(true, Ordering::Relaxed);
    crate::println!("  console rx      : interrupt {intid}, {RX_SIZE}-byte ring");
}
