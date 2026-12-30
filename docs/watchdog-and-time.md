# Watchdog, panic → reboot, SNTP (M8)

LeatOS has no isolation (`docs/architecture.md`): one stuck core or one
panic stops routing. A router that halts stays down until someone
power-cycles it. One that reboots is back in seconds.

## Fatal paths → reboot (`kernel/src/fatal.rs`)
A panic (`main.rs`), an unhandled CPU exception (`arch/*/exceptions.rs`)
and the software watchdog all end in `fatal::die()`. It:
1. masks IRQs;
2. stops the other cores (`smp::stop_others`; they `arch::cpu::park`,
   which never powers off, not even in smoke builds);
3. waits 3 s busy so the serial report drains;
4. stops the hardware watchdog;
5. resets (`arch::power::reset`).

A fault of another core meanwhile parks that core. Another fault of the
reporting core (in the report itself) ends the report: hardware watchdog
off, reset. Boot argument `panic=halt`
halts instead (hardware watchdog off too), for debugging. Faults before the clock runs (very early
boot) always halt, because they would only fault again.

## Watchdog (`kernel/src/watchdog.rs`, `drivers/watchdog.rs`)
Two layers:

| Layer | Catches | How |
|---|---|---|
| Cross-core check | one core stuck: endless poll, deadlock, IRQs masked, lost timer | every online core runs a `watchdog` task (`Priority::Datapath`, 1 s) that stamps `LAST_SEEN[core]` and checks the others; a core unseen for 5 s is reported with the task it is polling (`executor::polling`), then `fatal::die` |
| Hardware timer | all cores stuck, or the only core (`cores=1`) | petted by the checkers only while every core is fresh; timeout 30 s (`watchdog_secs=`) |

- A checker whose own last run is older than 2 s accuses no one: the
  whole machine was paused (a VM on a sleeping host). Not 5 s: after a
  pause of 4 to 5 s a core that ran almost a second before the checker is
  5 s late, and healthy.
- The hardware timer is stopped before a deliberate reboot, and petted
  right before an in-RAM upgrade (`upgrade::exec`). The new kernel's
  probe reloads it (never stops it), `watchdog::arm_early` arms it and
  `watchdog::start` arms it for good, so a new kernel that hangs on the
  way is still reset (docs/upgrades.md §6).
- `watchdog=0` turns both layers off (gdb); `hw_watchdog=0` the hardware
  timer only.

Hardware drivers (`HwWatchdog`: `start`, `pet`, `stop`, `fired_last_boot`):
- **i6300esb** (`drivers/i6300esb.rs`): QEMU `-device i6300esb`, added by
  `scripts/qemu-run.sh` (`QEMU_WDT=0` drops it). It is a PCI device, so it
  works on both arches. The registers decode the access width: preloads
  are 32-bit, reload/status 16-bit (`mmio::Region::read16/write16`), the
  config lock register 8-bit (`Pci::config_dword` + `Region::write8`).
- **AMD FCH** (`arch/x86_64/watchdog.rs`, the apu4): the EFCH layout of
  Linux `sp5100_tco`, found through the SMBus function 1022:780b rev ≥ 0x41.
  It uses PM index/data ports 0xcd6/0xcd7 and MMIO at 0xfeb00000 or
  0xfed80b00. Not testable in QEMU.
- **BCM2711 PM** (`arch/aarch64/watchdog.rs`, the Raspberry Pi, found in the
  DTB with or without PSCI): the power-management block that also resets and
  halts the Pi when there is no PSCI (Linux `bcm2835_wdt`). WDOG counts
  65536 ticks a second in 20 bits, so the timeout is cut to 15 s
  (`HwWatchdog::max_secs`); RSTC = full reset arms it, 0x102 stops it. A
  reboot resets through the same timer, so it cannot tell a watchdog reset
  apart (`fired_last_boot` false; the persistent log's end says). QEMU
  before 11.2 resets at once when it is armed: `hw_watchdog=0` (set by
  `qemu-run.sh`) leaves it off and keeps the cross-core check.

The boot log and `/api/status` (`watchdog`) say which layer runs and
whether the previous reset was the watchdog's.

Tests (`scripts/smoke-test.sh`; each passes only if a second boot is seen):

| Case | Fault | Negative control |
|---|---|---|
| `panic` | panic after boot | `QEMU_APPEND=panic=halt` |
| `wdt-task` | a task spinning in its poll on the last of 2+ cores | `QEMU_APPEND=watchdog=0` |
| `wdt-hw` | the same with `cores=1`, so only the i6300esb can reset; the next boot must report it | `QEMU_WDT=0` |

## SNTP (`crates/proto-sntp`, `kernel/src/net/ntp.rs`, `kernel/src/wallclock.rs`)
- `proto-sntp` (sans-IO) builds the request with a random cookie as the
  transmit timestamp: from the kernel's entropy, since a server sees its
  own cookie and must not be able to compute the next server's.
- A reply counts only if all of these hold:
  - mode 4, VN 3/4, from the server asked
  - the origin timestamp equals the cookie
  - stratum 1–15 (0 = kiss-o'-death)
  - LI ≠ 3, non-zero timestamps
  - the server's own root delay / 2 + root dispersion at most 1.5 s
  - its receive and transmit times 1 ms at most the wrong way round, and
    no further apart than our round trip (its clock was set in between)
- A kiss-o'-death: `RATE` rests that server for 64 s, doubling to 1024 s
  each time; `DENY` and `RSTR` for a day. The next request goes to another
  server; with none, polling waits.
- Polling: a burst of 4 requests 2 s apart, of which the lowest-delay
  sample wins. Then one request every 64 s, doubling to 1024 s while the
  samples agree within 128 ms with the fit's prediction (below); a jump
  starts a new burst. A steady sample whose delay is above twice the
  floor (the lowest since the burst) + 5 ms is skipped, as queueing on a
  loaded line skews its offset, by up to half of what it adds: so a jump
  no larger than that is skipped too; after 3 skipped in a row the next is taken
  and its delay is the new floor (`skipped` in `/api/status` `time`). A request is
  lost after 3 s, and 2 failures in a row move on to the next server.
  When nobody answers, retries back off from 8 s to 64 s. A burst cut off
  by a lost WAN starts over: its samples would be stale.
- NTP era 1 (after 2036) is handled with a pivot at 2026.
- Servers: `time.ntp_servers` (default `pool.ntp.org`; empty = off), or the
  boot argument `ntp=a,b`.
- Names are resolved through the router's own DNS forwarder. `LanServices`
  passes our queries to its resolver as if from the client `127.0.0.1:1`
  and routes the answers back, so they share its cache and upstreams. All
  addresses of a name (at most 8) are candidates, so a dead pool member
  costs seconds. Looked up again hourly, after 5 minutes if 8 requests in a
  row got no answer.
- The UDP socket sits on the WAN, at a random port in 60000–60999 (the forwarder lets UDP in only to bound client ports, docs/security-audit.md §5 item 7).
- Clock discipline (`proto_sntp::discipline`): the counter's rate is
  slightly wrong (x86_64: the TSC, calibrated in 10 ms against the PIT).
  A least-squares line through the last 8 accepted offsets (once 30 s
  apart) gives its rate error (the slope, clamped to ±2000 ppm) and a
  smoothed offset; open loop, the fit sees raw offsets only. The `Clock`
  follows the line: a difference is slewed out at 5000 ppm (time never goes
  back), beyond 128 ms it steps (the first sync too) and the history
  starts over. Log: `ntp : counter rate +N ppm, slewing N µs` when the rate
  first moves 5 ppm from the last logged; `/api/status` `time.rate_ppm`,
  the status page and the CLI's `status` show it. Host tests: 200, −300,
  30 and 0 ppm learned to 2 ppm, no step after the first, the poll interval
  reaches 1024 s, within 2 ms of the true time; the fuzz target checks the
  clock never runs backwards.
- `wallclock` keeps that `Clock` (Unix ns as a function of the uptime).
  The time is unknown until the first sync. It is shown on the status page and
  in `/api/status` (`time`).
- RTC (`crate::rtc`: x86_64 CMOS, ports 0x70/0x71; the CM4 IO board's
  PCF85063A on I2C, docs/raspberry-pi.md step 7; else none): read
  once at boot (`rtc : …` in the log) but never taken as the time; only
  DNS over TLS uses it, as a hint for certificate dates before SNTP
  (docs/dns-over-tls.md). On x86_64 only the time registers and the divider bits
  of status A are written, never the rest of CMOS (coreboot's options);
  the century is taken as 20.
- Keeping the RTC right (`wallclock::RtcSync`, polled by `net::ntp` from
  boot on): it counts whole seconds, so its error is measured by reads at
  planned instants, no busy wait. A read that shows second `r` between
  uptimes `ua` and `ub` bounds the RTC's offset (Unix time at uptime 0)
  to `[r − ub, r + 1 s − ua)`; the next read is planned where the middle of
  that interval would change the second, so each read halves it, down to
  1 ms (about 10 reads, one per second; at most 24). Done at boot (the
  hint), when SNTP first syncs, then hourly.
- A read that fails is repeated 0.25 s later; 4 failed in a row make the
  RTC unreadable.
- If the RTC is more than 100 ms off the wall clock (or unreadable), it is
  written at a wall-clock half second (within 2 ms, else at the next one):
  `rtc::write` holds the divider chain in reset while it sets the
  time and releases it last, and the first update follows 500 ms later
  (MC146818; QEMU models it), so the RTC's seconds start on true seconds.
  Log: `rtc : was N ms off after H h (±P ppm), set to … (divider released
  N µs from plan)` (the drift since the last write, against SNTP), then
  the check one second later: `rtc : set, N ms from the wall clock`. The
  wall clock itself still steps at each sync, so that is the limit of the
  RTC's accuracy. In QEMU (TCG) the check shows a few ms: the guest's TSC
  rate (calibrated against the emulated PIT) and the RTC (the host's
  clock) disagree.
- **A clock whose phase cannot be set:** the apu4's FCH ignores the divider
  reset for the sub-second count (2026-12-04): a write sets the seconds
  value, and they still tick where they did (−232 ms after writes planned
  for a first update 500, 732 and 963 ms after the release; the last one
  only moved it a whole second). Its phase drifts with the crystal (about
  +17 ppm there), so it is right to 100 ms only now and then; before this,
  it was rewritten every 9 s without end and its mark went stale. Now a
  check after a write that finds the RTC out of tolerance but its phase
  within 20 ms of where it was before the write concludes it
  (`rtc : a write does not move its phase (still N ms into the second):
  kept to the nearest second from now on`): from then on, for this boot,
  it is right within 550 ms (half a second plus a margin, so a phase
  drifting past ±500 ms is not rewritten back and forth), writes are
  planned half a second before its own tick (so the written second is the
  nearest one), and the mark is stored. After 3 writes in a row still out
  of tolerance or unreadable, the RTC is left until the next hourly
  measurement.
- Lab (`LEATOS_ARCH=x86_64 LAB_DOT=1 QEMU_EXTRA="-rtc base=2040-01-01"
  LAB_EXPECT_DATES=expired`): SNTP sets the RTC and the check after the
  last write finds it within 100 ms. With
  `LAB_ROUTER_ARGS=rtc_lab_phase=300` the first write puts the RTC's tick
  300 ms into the second and later writes leave out the divider reset, so
  QEMU keeps that phase (QEMU's SET path keeps it, as the apu4's RTC
  does): the conclusion must appear and the last check be within 550 ms.
  A first check within 100 ms is INVALID (left to chance, QEMU's phase
  stayed within ±125 ms of the lab's clock in 6 of 6 runs, hence the
  argument). Control: also `rtc_fixed_phase=0`: 3 writes, the RTC left
  300 ms off, the check fails.
- Lab: the ISP VM runs `busybox ntpd -l`, a stratum 1 server from the
  host's clock, and `dnsd` serves `ntp.isp.example`. `scripts/lab-test.sh`
  passes `ntp=ntp.isp.example` and checks the router's time against the
  host's (±5 s). Negative control: `LAB_ROUTER_ARGS=ntp=203.0.113.99`.
- `scripts/ntp-test.sh`: the clock with a broken WAN, server or RTC
  (docs/lab-tests.md).

## NTP server for the networks (`proto_sntp::server`, `net::ntp`)
- `time.serve` (default on; boot argument `ntp_serve=0|1`): UDP 123 is
  bound with DNS on every network's link (`LanServices`); the zone's input
  policy decides who reaches it (`allow` service `ntp`), never the WAN.
- Answered only once synced, and only client requests (mode 3, version
  1–4, ≥ 48 bytes); the reply is always 48 bytes, never larger than the
  request, and modes 6 / 7 get nothing, so no amplification. Requests
  from or to broadcast / multicast are ignored. Not synced, serving off,
  or not a client request: dropped silently, like an unbound port
  (`/api/status` `time.served` / `ignored`).
- The reply: the request's version and poll, stratum = the upstream's +
  1, precision 2⁻²⁰ s, root delay = the upstream's + our round trip to it,
  root dispersion = the upstream's + precision + 15 ppm × the time since
  the last sample, reference ID = the upstream's IPv4 address (IPv6: the
  first 4 bytes of its MD5), reference time = the last sample. 24 h
  without a sample: leap 3, stratum 16 (unsynchronised), so clients go
  elsewhere. New servers in the config: served from the last sample until
  they answer.
- Timestamps come from the disciplined clock. The receive time is taken
  when `svc` reads the request, so time spent queued toward `svc` counts
  as network delay, half of it as offset error (microseconds when idle).
- DHCP option 42 = the router's address on that network, while serving.
  No DHCPv6 option (no stateful DHCPv6); IPv6 clients can use the
  router's address directly.
- A `[[firewall.redirect]]` for UDP 123 still takes NTP addressed to the
  router too (`router_serves` leaves 123 out): whoever configured it wants
  that device as the time source. With `to = "router"` the router itself
  answers devices with hard-coded servers, from the server's address
  (docs/config-v2.md, redirects).
- Lab (`scripts/lab-test.sh`, every run): the client's request is
  answered with stratum 2 and a time between the ISP server's answers to
  two requests sent at the same moment (± 20 ms), and its lease carries
  option 42. Negative controls `LAB_ROUTER_ARGS=ntp_serve=0` and
  `ntp=203.0.113.99` (never synced).

## The RTC's time before SNTP (`wallclock::RtcSync`)
- Each RTC measurement that finds it within 100 ms of the SNTP-synced
  clock (550 ms if its phase cannot be set: the mark is then *coarse*, a
  bit in the stratum's byte) is a mark (Unix seconds, upstream stratum),
  stored with the
  leases (`leases` record version 3, docs/config-and-storage.md) once it
  is 6 h newer than the stored one: at most 4 writes a day.
- At boot, before any SNTP sync, the RTC is measured (about 10 s). If it
  reads at or after the stored mark and at most 7 days past it, the wall
  clock is taken from it (`rtc : holding its time until SNTP: …`); else
  `rtc : not taken as the time (never checked / reads before its last
  check / last checked N days ago)`. A reset RTC reads before the mark,
  one set far off beyond the window.
- While holding, the RTC is measured every 64 s and the measurements go
  through `proto_sntp::discipline` like SNTP samples: the counter's rate
  is learned against the RTC, slewed, never stepped back.
- The NTP server answers from it (`Source::from_rtc`): stratum = the
  mark's + 2, reference ID `LOCL`, reference time = the mark, root
  dispersion = 101 ms (tolerance + measurement; 551 ms from a coarse mark)
  + 50 ppm × the time since
  the mark; not served past 1 s (about 5 h, coarse 2.5 h; clients drop servers past
  1.5 s of root distance anyway). `/api/status` `time.rtc_hold`.
- DNS over TLS does not take the held time as known, only as the RTC's
  hint (docs/dns-over-tls.md): an RTC set back within the 7 days would
  refuse a new certificate, and SNTP needs DNS to correct it
  (`wallclock::synced_now`; `scripts/dot-test.sh`, part `clock`).
- WireGuard starts no handshake with the held time either: the peer keeps
  the newest timestamp it saw, so one from an RTC that is ahead would make
  it refuse the right time later.
- The first SNTP sync ends it (a step if needed, logged).
- Test: `scripts/holdover-test.sh` (x86_64) with negative controls.

Open: DHCP-provided NTP servers on the WAN.
