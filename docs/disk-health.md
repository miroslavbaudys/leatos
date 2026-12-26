# Disk health (SMART) and NVMe storage

Status (2026-12-03): ATA disk health done (steps 1–5; on the apu4 since 2026-12-03, 50906fe
persisted). NVMe storage and health done in QEMU and Proxmox (2026-12-04); a real NVMe disk is
left. Roadmap M19 and M20. The next paragraph is the state before this work.

The apu4 runs from an mSATA SSD since 2026-12-03 (docs/install.md §3.6), and nothing in leatos
tells us how that disk is doing: `drivers::ahci` sends IDENTIFY, READ / WRITE DMA (EXT) and
FLUSH CACHE (EXT) only, and keeps the model, serial and size. Newer boxes (x86 and aarch64)
mostly have only M.2 NVMe, for which leatos has no driver at all: no store, so no config,
leases, persistent upgrades or install target. This doc plans both: one health model for
every disk that can report one, and the NVMe driver that newer boxes need first.

## 1. What the disks can tell

### 1.1 ATA (SATA, mSATA): mostly vendor-specific

- **SMART RETURN STATUS** (B0h, feature DAh): the disk's own verdict, returned in registers,
  not data: LBA mid/high 4Fh/C2h = passed, F4h/2Ch = a threshold is exceeded.
- **SMART READ DATA** (D0h) and **READ THRESHOLDS** (D1h), one sector each: up to 30
  attributes of 12 bytes from byte 2 (ID, flags, value, worst, 6 raw bytes); offline and
  self-test status (bytes 362, 363), capabilities and poll times (367–374), checksum (byte 511:
  all 512 bytes sum to 0). Thresholds use the same slots (ID, threshold). The attribute **IDs,
  raw formats and units are vendor-specific**; only a few are de facto common (5, 9, 12, 187,
  194, 197, 198, 199).
- **SMART READ LOG** (D5h): summary error log 01h (error count, bytes 452–453) and the
  self-test log 06h (21 entries of 24 bytes from byte 2, index in byte 508).
- **SMART EXECUTE OFF-LINE IMMEDIATE** (D4h): short (01h) and extended (02h) self-tests in the
  background. Never the captive forms (81h, 82h): they block the disk, so store writes would
  time out.
- **General Purpose Logging** (IDENTIFY word 84 / 87 bit 5) with READ LOG EXT (2Fh): the
  **Device Statistics** log 04h is the standard part: page 1 (power-on resets, power-on hours,
  logical sectors written and read), page 5 (temperatures: current, highest), page 7 (SSD:
  percentage used). Each entry is a qword with "supported" and "valid" flags. Also the SATA
  **Phy Event Counters** log 11h (CRC and link errors). Cheap disks may lack all of it.

Every SMART command carries LBA mid/high = 4Fh/C2h and selects its subcommand with the
features register. It is polled like every other command (`Ahci::run`): IDENTIFY is already a
PIO data-in command that works on the apu4's FCH controller.

### 1.2 NVMe: one standard log

**SMART / Health Information** (Get Log Page 02h, 512 bytes, NVMe base spec), the same on every
drive:

| Bytes | Field |
|---|---|
| 0 | critical warning: 0 spare low, 1 temperature, 2 reliability degraded, 3 read-only, 4 volatile backup failed, 5 PMR unreliable |
| 1–2 | composite temperature (kelvin) |
| 3, 4 | available spare %, its threshold % |
| 5 | percentage used (may pass 100) |
| 32, 48 | data units read, written (16 bytes each; 1 unit = 1000 × 512 bytes) |
| 64, 80, 96 | host read and write commands, controller busy time |
| 112, 128, 144 | power cycles, power-on hours, unsafe shutdowns |
| 160, 176 | media and data integrity errors, error log entries |
| 192, 196 | minutes above the warning and the critical temperature |
| 200–215 | temperature sensors 1–8 |

Identify Controller gives the thresholds `WCTEMP` / `CCTEMP`. Optional: the self-test log 06h
and Device Self-test (admin 14h, `OACS` bit 4, NVMe 1.3+).

### 1.3 What QEMU emulates (read 2026-12-03, QEMU master)

- **ATA** (`hw/ide/core.c`, `cmd_smart`; our `QEMU_STORE_BUS=ahci`, Proxmox `sata0`): RETURN
  STATUS, READ DATA, READ THRESHOLDS, ENABLE / DISABLE, logs 01h and 06h, tests 0 / 1 / 2. Seven
  fixed attributes (1, 3, 4, 5, 9, 12, 190): power-on hours raw 1, temperature 31 °C, the
  checksum right. A command without 4Fh/C2h is aborted. `smart_errors` is never incremented, so
  the status is always "passed". A started test adds a self-test log entry (status 0) and
  updates byte 363. No General Purpose Logging (IDENTIFY 84 / 87 bit 5 clear), no READ LOG EXT:
  Device Statistics and Phy counters can only be tested with fixtures and on hardware.
- **NVMe** (`hw/nvme/ctrl.c`, `nvme_smart_info`): data units, host command counts (block
  accounting) and power-on hours (VM clock) are real; temperature fixed at 323 K (50 °C),
  warning threshold 343 K. The critical warning can be set at run time over QMP
  (`qom-set <id> smart_critical_warning <bits>`, also raises an asynchronous event), and the
  guest can lower the temperature threshold with Set Features below the current temperature,
  which sets bit 1. Available spare and its threshold are both 0, so "spare low" must need a
  non-zero threshold. No Device Self-test.

## 2. Design

### 2.1 Crates

```
crates/disk-health   the shared model: Health, Verdict, Finding, Delta, the policy
crates/ata           IDENTIFY, SMART data / thresholds / logs, Device Statistics → Health
crates/nvme          (M20) commands, completions, Identify, the health log → Health
```

All `no_std` + `alloc`, `forbid(unsafe_code)`, sans-IO: sectors in, structures out. `ata` and
`nvme` depend on `disk-health`, never the reverse. The NVMe driver needs `nvme`'s Identify
parsing (LBA format, capacity, maximum transfer size) anyway. The IDENTIFY parsing in
`drivers/ahci.rs` moves to `ata` (host tests, fuzzing).

**`disk_health::Health`**: each field an `Option`, set when the disk states it:

| Field | NVMe | ATA |
|---|---|---|
| `fails_now` (the disk's verdict) | critical warning ≠ 0 | RETURN STATUS failed, or a value ≤ its non-zero threshold |
| temperature now / highest / warning / critical | log, `WCTEMP` / `CCTEMP` | Device Statistics p. 5, else attribute 194 / 190 |
| percentage used | log | Device Statistics p. 7, else vendor 231 / 233 / 169 (marked estimated) |
| spare % and threshold | log | vendor 232 / 180, if present |
| media errors | log | 5, 187, 197, 198 (kept apart in the details) |
| link errors | — (PCIe AER out of scope) | 199, Phy Event Counters |
| unsafe shutdowns, power cycles, power-on hours | log | 192 / 174, 12, 9 or Device Statistics p. 1 |
| bytes written / read | data units × 512 000 | Device Statistics p. 1, else 241 / 242 (vendor units) |
| last self-test | log 06h, if supported | SMART log 06h |

**`Verdict`**: passed, warning or failing, with a list of **`Finding`s** (a reason code and
the values behind it), so the page can say why:

- failing: `fails_now`; percentage used ≥ 100; NVMe read-only or reliability degraded.
- warning: an ATA attribute's worst value was ≤ its threshold; media errors > 0; spare below
  a non-zero threshold; percentage used ≥ 90; temperature ≥ the warning threshold; the last
  self-test failed; the SMART data checksum is wrong (a warning, as in smartctl).
- link errors (199, Phy CRC counters) are a separate finding, "slot or cable", not wear: the
  first mSATA in the apu4 failed at the link (docs/install.md, step 5).

**`Delta`**: two snapshots → what rose (media errors, link errors, unsafe shutdowns, highest
temperature) and the write rate (bytes written per day), so we see how much leatos's lease,
config and upgrade writes wear the SSD.

The details stay per format: `ata` keeps its attribute table (ID, name where known, value,
worst, threshold, raw), `nvme` the raw log fields. Names only for standard and common IDs;
the rest show as ID + raw.

### 2.2 Drivers

- **AHCI**: `run()` gets a `features` argument; SMART commands use device byte 0 and
  `lba = 0xC24F00 | log address`; a helper reads LBA mid/high from the D2H register FIS in
  the received-FIS area (offset 40h, bytes 5–6) for RETURN STATUS. `Ahci::health_raw()`
  returns the raw sectors (§1.1), each step optional: a disk that aborts one command still
  reports the rest. CHECK POWER MODE (E5h) first: a spinning disk in standby is not woken.
- **`Disk::health_raw()`** → `Option<RawHealth>` (`Ata(..)`, later `Nvme(..)`); `None` for
  virtio-blk, virtio-scsi and SD (no standard health data; correct for virtual disks).
- No new `unsafe`: the buffers are the drivers' existing `DmaRegion`s.

### 2.3 Kernel

- **`disk_health.rs`**: the `svc` task owns the store and its `Disk` (`main.rs` →
  `spawn_net`), so it reads health at boot and then every 30 min, serialised with store I/O on
  the one command slot; a read is a few ms of polling with yields, the datapath is never
  involved. The result goes into a static snapshot (`spin::Mutex`, like `store::probes()`):
  mgmt and the CLI never touch the disk.
- **Back-off**: after 3 failed reads polling stops and the page shows why. A failing command
  costs a port recovery (`recover()`, maybe a COMRESET) on the disk that holds the store.
- **Other disks** (e.g. a second SATA disk): read once in `store::open`, before it is dropped.
- **Log lines** when the verdict changes, a counter in `Delta` rises, or the highest
  temperature goes up.
- Disks in QEMU and Proxmox show QEMU's fixed values, labelled with their model
  ("QEMU HARDDISK"), so they are never read as real health.

### 2.4 Interfaces

- `/api/status`: a `disk` object (verdict, findings, temperature, percentage used, power-on
  hours, bytes written per day).
- `GET /api/disk`: the shared fields plus an `ata` or `nvme` details object.
- `GET /api/disk/raw` (logged in only; step 1, done): every disk's raw health data as hex, a
  refused part as `{"error": ...}` (fixtures for the crates). A path of its own: mgmt drops query
  strings.
- `POST /api/disk/selftest/short` | `/extended` (logged in only): background tests only.
- CLI `disk`; a "Disk health" card on the web interface's Disk page.

## 3. NVMe storage (M20)

- **Driver** `drivers/nvme.rs`, polled like the other disk drivers (no interrupts, yields
  while waiting): admin queue plus one I/O queue pair in owned `DmaRegion`s, doorbells through
  `mmio::Region`, controller enable / reset with `CAP.TO` timeouts, PRP lists, requests capped at
  64 KiB like every `Disk` (`DISK_MAX_SECTORS`), FLUSH for `Disk::flush`. One namespace (the
  first active one).
- **Sector size**: the store and the installer assume 512-byte sectors. A namespace formatted
  with 4 KiB LBAs is refused at first, as AHCI refuses them now (§5).
- `Disk::Nvme`, store probe, installer target, `build-image.sh` / installer docs; booting from
  NVMe is the firmware's job (UEFI: `leatos-efi`, docs/uefi-and-pie.md).
- **Tests**: QEMU `-device nvme` as `QEMU_STORE_BUS=nvme` in store-, lease-, cli-, persist- and
  install-test (x86_64 and aarch64, also `LEATOS_BOOT=uefi`); fuzz the `nvme` crate's parsing.
  Proxmox offers no NVMe in its GUI (only `args:`), so hardware checks wait for the next box.

## 4. Tests

- **Host**: `cargo test` in the three crates with fixtures: QEMU's ATA table, raw dumps from the
  apu4's mSATA (`/api/disk/raw`), NVMe logs; property tests of the policy in `disk-health`. Fuzz
  targets `ata` and `nvme` (M20).
- **Lab, ATA** (`QEMU_STORE_BUS=ahci scripts/store-test.sh`, case `health`): the page shows 7
  attributes, 31 °C, power-on hours 1, passed; after `POST /api/disk/selftest/short` the
  self-test log has one entry with status 0. Negative controls: the boot argument `smart_sig=0`
  that omits 4Fh/C2h (QEMU aborts: the check fails), and `QEMU_STORE_BUS=virtio` (not
  available, no attributes).
- **Lab, NVMe** (M20, done 2026-12-04, §7): passed at boot; `qom-set ... smart_critical_warning
  4` over QMP turns it to failing with a log line; the control without the `qom-set` stays
  passed. The log's write commands must rise after a store write (proves the log is live, not a
  constant; data units would not do: QEMU rounds them up to 1000 sectors, so a small write may
  not move them).
- After the AHCI change also, per CLAUDE.md: `QEMU_STORE_BUS=ahci` store-, lease-, cli-
  (also x86_64), persist- and install-test; `cargo kcheck-x86`.

## 5. Steps

1. AHCI: `features`, D2H registers, `health_raw()`, `/api/disk/raw`. **Done in QEMU
   2026-12-03** (§7).
2. A raw dump from the apu4's mSATA (G5RM3G032-M) with an in-RAM upload (a reboot undoes it;
   the user's OK first: it is the home router). **Done 2026-12-03** (§7).
3. `crates/disk-health` + `crates/ata` with QEMU's and the apu4's dumps as fixtures; fuzz `ata`.
   **Done 2026-12-03** (§7).
4. Kernel: poller, snapshot, back-off, log lines; API, CLI, web page; lab check and controls.
   **Done in QEMU 2026-12-03** (§7).
5. On the apu4: persisted, the values against what the disk's vendor tool or smartctl shows
   (once, with the disk in another machine, or skipped). **Done 2026-12-03** against the raw
   dump of step 2 (§7); smartctl skipped.
6. M20: `crates/nvme`, the driver, `QEMU_STORE_BUS=nvme`, installer target. **`crates/nvme`
   done 2026-12-04**: registers, commands, completions and rings, PRPs, Identify, the SMART and
   self-test logs into `Health` (the conversion of step 7 included), host tests from the spec's
   layouts and QEMU's values (a fixture from QEMU follows with the driver); fuzz `nvme`.
   **The driver done in QEMU 2026-12-04** (§7): `Disk::Nvme`, `QEMU_STORE_BUS=nvme`, installer
   target; health (`Disk::health_raw`) and the QMP check are step 7.
7. NVMe health: one conversion into `Health`; the QMP check and its control. **Done in QEMU
   2026-12-04** (§7).

## 6. Open questions

- Poll interval: 30 min, or shorter for the temperature (the CPU temperature keeps a history,
  `drivers::cputemp`)?
- Self-tests on a schedule (e.g. a weekly short test), or only on request?
- A disk-health alarm beyond the log (status page banner only, for now)?
- 4 KiB-sector NVMe namespaces: refuse, or translate in `Disk` (the store's sector math
  assumes 512)?

### 6.0 TRIM: not used (decided 2026-12-03)

The apu4's mSATA supports TRIM (IDENTIFY word 169) but promises nothing about reads after it
(word 69: neither deterministic nor zeros), so a trimmed sector may return an old record with a
valid CRC: never inside leatos's partitions, which the installer zeroes for that reason
(docs/install.md §3.3). Elsewhere it would gain little: leatos writes a few MB a day (leases,
config, 5.6 MB per stored kernel), rewriting the same store slots, which frees the old flash
pages anyway; 0 % used. The only gain would be a one-off TRIM of the space past the 80 MiB
image by the installer (spare area for the controller if a factory test left it mapped: 229 GiB
written in 8 h). Not worth a command and a lab check now; revisit with NVMe (Deallocate) if a
disk's wear ever shows it.

### 6.1 Before the machine stops (decided 2026-12-03)

Data never depends on it: the store flushes the disk's cache after every record's payload and
header (`store.rs`), the installer before its reset. What is left is the disk's own state: a
power cut without warning counts as an unsafe shutdown (ATA 174 / Device Statistics, NVMe
"Unsafe Shutdowns") and, on an SSD without power-loss protection, can cost it its mapping cache.

How each way of stopping treats the disk's power:

- **Power pulled:** cut without warning on every board: unsafe, and nothing can change that.
- **kexec** (in-RAM upgrade): the power stays.
- **Reboot, panic, watchdog** (CF9 `0x06` / PSCI `SYSTEM_RESET`): the board decides. On the
  apu4 it stays (174 and 12 unchanged over a persisted upgrade's reboot); other x86 boards
  usually keep it, a few power-cycle; on aarch64 boards a PMIC reset often cuts it.
- **Power-off** (ACPI S5 / PSCI `SYSTEM_OFF`): always cut. Not used on the apu4 (no button).

So the apu4 gains nothing (its 18 unsafe shutdowns are power pulls), but a box with a power
button or the guest agent's shutdown on real disks does. What leatos does, in `svc` before it
hands a reboot, power-off or kexec to the datapath (after the leases are saved):

- **Every disk: the cache flushed** (`Disk::shutdown`). Cheap; covers boards whose reset cuts
  power.
- **ATA, power-off only: STANDBY IMMEDIATE** (E0h, `Ahci::standby`): the disk saves its state
  and parks, so the cut that follows is a safe shutdown. Not on a reboot: the power normally
  stays, and a spinning disk would only spin down and up again.
- **NVMe (M20): the shutdown notification** (CC.SHN = normal, wait for CSTS.SHST = complete,
  bounded by RTD3 entry latency) on every path, as Linux does: the driver must stop the
  controller before a kexec anyway (no DMA into the next kernel), so it costs nothing extra.
- **eMMC** (aarch64 boards, no driver yet): its power-off notification (EXT_CSD 34) likewise.
  SD cards: leatos never turns their cache on, nothing to do.
- **Panic and watchdog resets** stay immediate: a hung system cannot wait for a disk.
- **Not covered:** a pulled cord. Nothing can be.

Checked by the smoke case `power-disk` (x86_64: the power button with an AHCI store, QEMU's
`ide_bus_exec_cmd` trace shows FLUSH CACHE EXT then STANDBY IMMEDIATE after the press; control
`disk_shutdown=0`: none).

## 7. Progress

**Step 1 (2026-12-03, QEMU).** `Ahci::health_raw` (`drivers/ahci.rs`): IDENTIFY, CHECK POWER
MODE (standby: stop), SMART RETURN STATUS from the D2H register FIS (cleared before, type 34h
required after), READ DATA, READ THRESHOLDS, logs 01h / 06h when the SMART data says they
exist, and with General Purpose Logging the log directory, Device Statistics (page 0, then 1, 5,
7 if listed) and the Phy Event Counters. A timeout or a port that stays busy ends the read.
`disk_health.rs` reads every AHCI disk once in `store::open` (before the store probe takes it),
logs `disk health : <name>: SMART passed, 7 attributes; read ...` and serves
`GET /api/disk/raw`. On aarch64 and x86_64 with `QEMU_STORE_BUS=ahci`: passed, the 7 attributes
of QEMU's table (190 = 69, raw 1Fh = 31 °C, threshold 50), both checksums right, logs 01h and
06h read, no GP logs (QEMU has none); 401 without the password. `QEMU_STORE_BUS=virtio`:
`"health": null`, no log line.

**Step 2 (2026-12-03, apu4).** 8caab20 uploaded in RAM; the raw dump is kept in
`target/apu4/disk-health-raw-2026-12-03.json` (gitignored: IDENTIFY holds the serial; blank it
in the fixture). The G5RM3G032-M (firmware 2.71, SSD, TRIM, link at 6 Gb/s) gave every part but
the SMART error log: RETURN STATUS passed, both checksums right, 22 attributes, the self-test log
(no test run yet), GP log directory, Device Statistics pages 0, 1, 5, 7, Phy Event Counters. The
first real run of the GP-log path; the boot carried on normally after the abort.

What the parser (step 3) must handle, from this disk:

- **Claims a log it refuses:** SMART data byte 370 says error logging, but log 01h is aborted
  (error 04h ABRT); GP log 03h is not in the directory either. A refused part is not a finding.
- **No real temperature:** attribute 194 raw 80h / 81h / 7Fh (current / highest / lowest) and
  Device Statistics page 5 current = highest = 80h (128): a constant, i.e. no sensor, though
  page 5 marks the entries valid. 80h as a signed byte is −128; treat it and anything above
  the specified maximum (page 5 offset 58h: 65 °C here) as "no temperature".
- **Power-on hours packed:** attribute 9 raw `07 00 00 00 20 63`: only the low 32 bits are hours
  (7; Device Statistics page 1 agrees). Read the vendor fields' widths per attribute.
- **Write counters disagree:** attribute 241 = 59 and 242 = 30 (GiB written / read, the Phison
  style) fit a factory test of a 30 GB disk (two full writes, one full read); Device Statistics
  page 1 says 481 746 308 sectors written (246.7 GB), about 3.9 × more. Prefer the standard
  field only when it is plausible against capacity × hours, else mark both; settle on this disk
  by measuring a known write (a stored kernel: ~5.6 MB) between two reads.
- **Wear:** Device Statistics page 7 percentage used 0; attribute 231 (life left) 100,
  threshold 10; 230 raw 100. 5, 196, 187, 171, 172, 181, 182, 195, 201, 204 all 0.
- **Unsafe shutdowns:** attribute 174 = 18 of 22 power cycles. Some are the factory's; the rest
  are the apu4's resets and power-offs: leatos never tells the disk it goes down. Linux sends
  STANDBY IMMEDIATE only before a power-off, not a reboot; an SSD without power-loss protection
  may lose its mapping cache in an unsafe power cut. Since 2026-12-03 leatos flushes the cache
  before every orderly stop and sends STANDBY IMMEDIATE before a power-off (§6.1).
- **Phy counters (since power-on):** 009h (PhyRdy → PhyNRdy) 1, 00Ah (COMRESET signatures) 2,
  every CRC and R_ERR counter 0: the link is clean (the earlier Transcend failed at the link).

**Step 3 (2026-12-03, host).** `crates/disk-health` (the model, `assess`, `rises`,
`write_rate`; 10 tests) and `crates/ata` (IDENTIFY, SMART data / thresholds, self-test log,
Device Statistics, Phy counters, `report` → `Health`; 11 tests). Fixtures in
`crates/ata/tests/fixtures`: QEMU's AHCI disk and the apu4's mSATA (serial and WWN blanked,
IDENTIFY checksum redone). The apu4's disk reads as passed with one informational finding
(`CountersDisagree` on 241); temperature none (80h dropped), warning limit 65 °C, 0 % used, 0
media and link errors, 18 unsafe shutdowns, 22 power cycles, 7 h. Changes against §2.1: 233 is
never read as wear (this disk counts GiB in it), a raw 194 / 190 is only its low byte, signed.
Fuzz target `ata` (600 s clean).

**Step 4 (2026-12-03, QEMU).** `disk_health.rs` parses with `crates/ata`, polls the store disk
every 30 min from `svc` (every minute while a self-test runs, 3 s after one starts), logs at boot
(`disk health : 00:03.0/0: passed (31 °C, 1 h, 7 attributes)`) and on a verdict change or a rise,
and stops after 3 failed reads. A read also fails when SMART is on but status and data are both
refused (else such a disk would read "passed"). `/api/status` `disk_health`, `GET /api/disk`,
`POST /api/disk/selftest/short|extended` (a store op in `svc`), CLI `disk`, a "Disk health" card
on the Disk page (attributes on demand). The lab's control is the boot argument `smart_sig=0`
instead of a `fault-smart` feature (as the other lab controls). store-test (aarch64 and x86_64,
ahci and virtio), cli-test (ahci both, virtio), lease-, persist- and install-test (ahci) pass.

**Step 5 (2026-12-03, apu4).** 50906fe persisted (`upload.sh --persist`: slot A, seq 1,
confirmed after 30 s). The card and `/api/status` show the mSATA as passed, 22 attributes, no
temperature (limit 65 °C), 0 % used, 0 media and link errors, 18 unsafe shutdowns, 22 power
cycles, 8 h; finding "write counters disagree (attribute 241)". **The write counters settled:**
Device Statistics' sectors written rose by 5 618 176 bytes since the step 2 dump, the stored
kernel (5 616 696 bytes) plus a few KiB, so it counts exactly; attribute 241 stayed at 59 (a
coarse vendor unit). The standard counter is the one shown; the finding stays informational.
A kexec reboot is no power cycle: 12 and 174 unchanged.

**Step 6, the driver (2026-12-04, QEMU).** `drivers/nvme.rs` over `crates/nvme` (§3): polled,
admin + one I/O queue pair, the first active namespace, 512-byte LBAs only, requests split at
MDTS, FLUSH, a reset before the next command after an abandoned or timed-out one, the shutdown
notification before a power-off. Boot line: `store : 00:01.0 NVMe QEMU NVMe Ctrl (serial
leatos-nvme, firmware 11.1.3), namespace 1, … NVMe 1.4`. With `QEMU_STORE_BUS=nvme` pass:
store-test (aarch64 HVF, x86_64, aarch64 TCG with 4 cores, and `-global nvme.mdts=1`), lease-
and cli-test (both arches), persist-test (both arches, and mdts=1: kexec into a kernel that finds
the controller enabled), install-test (x86_64: written, verified, and SeaBIOS boots the NVMe
disk). **The split is real:** QEMU's `pci_nvme_read` trace of persist-test's last boot shows 691
reads of 16 blocks (8 KiB) with mdts=1, against 86 of 128 blocks (64 KiB) with the default.
**Under UEFI (2026-12-04).** OVMF and AAVMF boot an `build-image.sh --uefi` image from the NVMe
disk (`Boot0001 "UEFI QEMU NVMe Ctrl leatos-nvme 1"`), `leatos-efi` loads the kernel, and the
driver takes over the controller the firmware used (disable, enable): health passed, the store
found on p2. `LEATOS_BOOT=uefi QEMU_STORE_BUS=nvme` smoke passes on both arches (panic and
watchdog resets reboot from the NVMe disk), and install-test with an NVMe target: the installer
through `leatos-efi`, the installed disk boots through its own.

**On Proxmox (2026-12-04, KVM; docs/proxmox.md §1.4).** Store-, persist-, lease-, cli-test and
smoke `power-disk-nvme` on NVMe pass on the host under KVM; VMs with an NVMe disk through `args`
boot it with SeaBIOS (Limine) and OVMF (`leatos-efi`), q35 and i440fx, the installer installs
onto it, and `qm shutdown` sends the shutdown notification. Left for M20: a real NVMe disk.

**Step 7, NVMe health (2026-12-04, QEMU).** `Nvme::health_raw` reads Identify Controller, the
SMART / Health log for all namespaces and, if OACS says so, the self-test log; `self_test` sends
Device Self-test. `disk_health.rs` keeps a `Report` per format (`crates/ata` or `crates/nvme`),
one update path: a read without the health log is a failed read; boot line `disk health :
00:01.0: passed (50 °C, 0 % used, 0 h, 0 unsafe shutdowns, spare 0 % (threshold 0 %))`;
`/api/disk` adds `nvme` (controller, the whole log, self-tests), `/api/disk/raw` the pages as hex,
the web card a "Spare" row, the CLI a line with the critical warning and the write commands.
`disk_poll_s=` (default 1800) lets the lab poll every 2 s. store-test with `=nvme`: passed, the
log's write commands 0 → 3 after a config save, still passed after several polls (the control),
`qom-set smart_critical_warning 4` → failing with "reliability degraded" and a `passed ->
FAILING` line within seconds; self-test 409 (QEMU's controller has none). Shutdown: smoke
`power-disk-nvme` shows `flush_ns` then `mmio_shutdown_set` after the power button, and the
control `disk_shutdown=0` shows neither (fails).
