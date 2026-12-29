# Data partition

Status (2026-12-05): steps 1 to 6 done in QEMU (`config_store::data`: header, blob and ring
areas, fuzz `data`, `leatstore data`; the kernel finds p3, `storage data status`, `create`,
`format`, also on the web page; the installer makes p3; the blocklist set saved and loaded;
the kernel log saved in the `log` ring, `log disk`, the Logs page). On the apu4 since
2026-12-05: p3 made from the web page (30453 MiB on the mSATA), 651d257 persisted; the saved
blocklist set loads at boot (44 ms). Step 7 done 2026-12-12: 146.7 h on the apu4 with an hourly
blocklist and the log ring, then a reboot (roadmap footnote ⁵). Done; roadmap M22.

When this was planned, LeatOS used the first 80 MiB of its disk (128 MiB since 2026-12-26): the
boot partition (p1) and the store (p2, docs/config-and-storage.md). The rest was unused: 30 GB
on the apu4's mSATA, 8 GB on its SD card, whatever a Proxmox VM was given. Things that are too
big for the store, or written too often for it, have nowhere to go: the blocklist set (about 10
MB, daily), logs that survive a power cut (pstore does not: the apu4's firmware clears RAM on a
reboot), later metrics history or packet captures. This doc plans a third partition for them.

## 1. Decisions

Agreed with the user on 2026-12-05:

- **A partition of its own, not a bigger store.** The store holds config, leases and kernels:
  small, rarely written, and losing it means booting with defaults. The data partition holds
  things the router can fetch or start again: gigabytes, written often. A bug in one must not
  reach the other, so p2 stays exactly as it is.
- **It takes the rest of the disk** (up to the MBR's 2 TiB limit).
- **Existing installs get it from a CLI command** (§5.2), after confirmation; new installs
  from the installer (§5.1).
- **Own milestone, M22.** The blocklist set is the first user, logs come later in it (§9).

## 2. Layout

```
p1  0x0c  FAT32     boot (Limine / EFI + kernel)          1–64 MiB
p2  0xda  64 MiB    store, header RRSTORE1                64–128 MiB
p3  0xda  rest      data, header LEATDATA                 128 MiB – end of disk
```
Installed before 2026-12-26: p2 is 16 MiB and p3 starts at 80 MiB.

- **Same MBR type 0xda, told apart by the header magic.** `config_store::mbr::find_store`
  takes the first 0xda entry, which is p2: every kernel since the store, the boot partition's
  golden one and rollback targets included, never looks at p3. The store probe also refuses
  any partition whose sector 0 is not a valid `RRSTORE1` header, so p3 can never be taken for
  the store.
- **Only on the store's disk.** The data partition the kernel uses is the 0xda entry after
  the store's on the same disk, whose header carries the store's ID (§3). A second LeatOS disk
  (an SD card kept as a rollback beside the mSATA) has its own p3, which stays untouched.
- **Expendable.** Without a usable p3 the router behaves as today: blocklists are fetched
  after boot (fail-open), logs go to the console and pstore only.

## 3. Format

No filesystem: FAT is not power-fail safe and has no use for this, ext4 or similar would be a
large driver. The users are a handful of known objects, so the format reuses the store's
(`crates/config-store`, sans-IO, fuzzed) with one new kind of area.

### 3.1 Header

Sectors 0 and 1 hold two copies of the header, sealed with a CRC as the store header; the copy
with the valid CRC and the higher generation wins, so rewriting it (an area added) can never
lose both.

| Bytes | Field |
|---|---|
| 0..8 | magic `LEATDATA` |
| 8..10 | layout version (1) |
| 10..12 | sector size (512) |
| 12..14 | number of areas (≤ 16) |
| 16..24 | partition size in sectors when formatted |
| 24..280 | areas, 16 bytes each, as the store's: name (8), first sector (u32), size in sectors (u32) |
| 280..288 | ID of the store this partition belongs to (§2) |
| 288..304 | kind of each area: 1 = blob, 2 = ring |
| 304..312 | header generation (u64, higher = newer) |
| 312..320 | format ID: random, new with each format (0: formatted before there was one) |
| 508..512 | CRC-32 of bytes 0..508 |

Sector numbers are relative to the partition and u32, so 2 TiB at most, which is the MBR's
limit anyway.

### 3.2 Blob areas (A/B, exists)

Two equal slots holding the store's records unchanged (`RREC` header sector with area name,
`seq`, version, length, payload CRC; then the payload). A write goes to the slot that is not
current, is read back and verified; the higher valid `seq` wins (docs/config-and-storage.md
§3–4). For things replaced whole: the blocklist set.

### 3.3 Ring areas (new)

Append-only, for logs and later metrics. The area is cut into **blocks** of 1 MiB. A write
appends one **batch**: a header sector (magic `RLOG`, area name, batch `seq` (u64), payload
length, payload CRC, the partition's format ID, header CRC) and its payload, padded to whole
sectors. A batch never crosses a block; when the current block is full, the next block (oldest
data) is started, wrapping at the end of the area.

- **Finding the head at boot:** read the first sector of every block (1024 reads for a 1 GiB
  area), take the block with the highest valid `seq`, walk its batches while each is valid and
  its `seq` is one more than the last. The next batch goes right after the last good one.
- **Power cut:** a batch half written fails its CRC and is overwritten by the next one. Old
  batches left behind it from a previous lap have lower `seq`s, so the walk never takes them.
  At most the batch being written is lost.
- **Reading back** (mgmt, CLI): newest blocks first, walking each forward.

Fuzz target `data`: the header, a ring scan over arbitrary sectors (torn batches, stale laps,
garbage), compared with a model.

As built (step 1, `config_store::data`):

- The size field of a ring's entry is its whole size (whole blocks, at least two); a blob's is
  the slot size, as in the store. Kinds at bytes 288..304, generation at 304..312.
- `RingScan` reads each block's first sector (header only); `walk_block` checks whole batches;
  `RingHead::find` puts the next batch after the newest block's last good one. A newest block
  whose first batch has a header but a torn payload is written again from its start with that
  `seq`, so `seq`s stay contiguous.
- A batch that a later torn try makes whole again (the earlier try's header over a payload
  that matches it) is valid and read back: it is data that was meant to be written. The fuzz
  model accepts exactly that (found by the fuzzer).
- Reading back (`RingRead`) follows the chain: a block's last batch must be followed by the
  next block's first. The oldest block, partly overwritten by a torn write as its next lap
  began, can hold intact batches after a gap; the chain ends the reading there, so a read is
  always one unbroken run of `seq`s (found by the fuzzer).
- `mbr::find_data` (the first 0xda entry after the store's, starting at or after its end) and
  `mbr::with_partition` (one entry set, LBA only, the rest of the sector kept), for step 3.
- `leatstore create --data-mib M` (a data partition after the store), `data format [--force]`,
  `data show` (header copy and generation, store ID check, blob slots, each ring's batches and
  head).

As built (step 2, kernel):

- `store::probe` looks for p3 on the store's disk (`probe_data`): used only if it lies on the
  disk, a header copy is valid and it names this store's ID; else the store works as before and
  the boot line says why (`not formatted`, `belongs to store …`). Nothing is written to a p3
  that fails a check.
- `Store` moves p3's sectors with the store's code, bounds-checked per partition:
  `data_read_current` / `data_write_record` (blob areas, for step 5), `ring_open` (scan, head
  kept), `ring_append` (payload, flush, header, flush, read back; after a failure the next
  append scans again), `ring_read` (newest first, through `RingRead`).
- `kernel/src/datapart.rs`, in `svc` after the leases: scans `log`, appends one batch per boot
  (`boot: leatos <build> (<arch>), N ms after start`; the real log is step 6), keeps the status
  for the CLI's `storage data [status]` and `/api/status` `data`.
- `scripts/data-test.sh`: found, batch 1, after `reboot` batch 2 (where batch 1 ended), read back
  by `leatstore`, store ID unchanged; controls: both header copies damaged, and another store's
  p3: not used, nothing recorded, p3's bytes unchanged (hash).

As built (step 3):

- `config_store::data::plan_create` (pure, host-tested): the entry after the store's (every
  later one empty, no protective GPT entry), from the last partition's end (any entry's,
  1 MiB aligned) to the disk's end less 33 sectors (1 MiB aligned, at most 2 TiB), at least
  16 MiB; the new MBR sector and the standard layout. `format_zero_lbas`: each blob slot's
  header sector and each ring block's first sector, zeroed before the header. Batches deeper
  in a block stay on the disk; they carry the earlier format's ID, so they are never read, even
  where one follows the new ones with the next `seq`. The ID is not in the plan (it is made
  twice and compared), it comes in as the header is written. A kernel from before the ID
  ignores it: it reads a new partition, but its batches there (ID 0) are not read later.
  `reformat_layout`: one generation above a valid old header.
- The confirmation is a second command, not a prompt: `storage data create` / `format` show
  what they would write and remember it; `… yes` within 60 s writes exactly that, after
  planning again on the disk as it is now gives the same (else "the disk changed", nothing
  written). `yes` without a plan shown is refused.
- `Store::data_create`: format (areas' first sectors, flush, header copy 0, flush, copy 1,
  flush, read back), then sector 0, flush, read back, then probed as at boot: in use at once.
  Writes outside the store's disk or over the store are refused (`Part::At`).
  `data_format`: the same on the partition the MBR names, whatever its header.

As built (web interface, 2026-12-05; for routers without a serial console):

- `POST /api/storage/data/create` and `/format` (password, a store op in `svc`): the plan, the
  same text as the CLI's, and `confirm_within_s`; `…/create/confirm` and `…/format/confirm`
  write it as `yes` does (same plan, same check, refused without one shown in the last minute).
  The CLI and the web share one plan (`datapart::run`).
- `/api/status` `data`: the disk's size and MBR entries (`partitions`), the store's areas with
  their newest record's size (`store`; header sectors only), and either the data partition's
  areas with their use (a blob's newest record, a ring's blocks in use, kept by the appends,
  so no scan) or what `create` would make (`create`, `create_refused`) and whether `format`
  can start one again. Refreshed at boot and after every store operation.
- The Disk page's "Disk usage" card: the partitions and the store's and the data
  partition's areas as bars; Create / Format show the router's plan, a second button writes it.
- A partition just made or formatted gets the blocklist set at once (no wait for a download).
- The commands run in `svc` (`CliAction::Storage`), so the CLI waits; there is no web form
  yet.

As built (step 4): `install::data_partition` after the image is written and read back (and the
kept config stored): `Store::data_plan_create` + `data_create` on the new store, the same code
as the CLI. A refusal or failure is logged, the install still succeeds. `install_data=0` makes
none (the install-test control: the earlier install's p3 entry is gone with the image's MBR).
install-test's fresh case: p3 = 128 MiB to 175 MiB of a 176 MiB target, bound to the store, its
untouched sectors still 0xff, the installed disk finds it and records its boot.

As built (step 5): the `blocklst` record, payload version 1 = `proto_dns::block_saved`
(docs/dns-blocklists.md §8). `datapart::load_blocklists` / `save_blocklists`; the key is the
saved set's. Tests: data-test 7 (a set written by `leatstore data blocklist-put`, loaded,
names blocked before any fetch; controls: no set, a URL no longer configured), `LAB_BLOCK`
(saved after the lists load, both lists in the record; control `LAB_BLOCK_DATA=0`), fuzz
`blocklist` (any payload; decode then encode gives the same bytes).

### 3.4 Default areas

| Area | Kind | Size | Contents |
|---|---|---|---|
| `blocklst` | blob | 2 × 64 MiB | the blocklist set (§6) |
| `log` | ring | 1 GiB | the kernel log, in batches (§7) |
| `traffic` | blob | 2 × 2 MiB | the traffic history (docs/traffic.md), since 2026-12-22 |
| `clients` | blob | 2 × 2 MiB | where Wi-Fi clients were (docs/unifi-devices.md §23), since 2026-12-25 |
| `air` | blob | 2 × 1 MiB | how busy the Wi-Fi channels were (docs/unifi-devices.md §28), since 2026-12-25 |
| `flows` | blob | 2 × 3 MiB | what went through the UniFi devices (docs/unifi-devices.md §31) |
| (free) | | the rest | for later areas; added by rewriting the header (§3.1) |

On a small partition (QEMU test disks) the sizes scale down: under 256 MiB, each blob slot
gets a quarter, `traffic` its 4 MiB and the ring the rest, without `clients`, `air` and
`flows`; under 16 MiB the partition is not used.

A partition made before `traffic`, `clients`, `air` or `flows` gets it on the first save of a
history, if there is room after the last area: `Store::data_add_blob` zeroes the new slots' header
sectors, then writes the header copy not in use, one generation up. The other areas stay as they
are; an older kernel uses them and ignores the new one. Without room the history stays in memory.

## 4. Kernel rules

- **The store keeps its rule:** the kernel never formats p2 (only `leatstore` does).
- **The kernel formats p3 only on an explicit request:** the installer writing a disk the user
  chose, or the CLI command of §5.2 after confirmation. A p3 whose header is not valid at boot
  is **not** formatted: the router runs without it and says so (status, boot log); `storage
  data format` (with confirmation) starts it again. Never automatically, so a misread disk or
  a foreign partition of type 0xda is never written. CLAUDE.md's storage rule gets this
  wording once it is built.
- Every access is checked to lie inside p3, as for the store.
- Writes run in `svc` and yield while the disk works (the store's way); big reads (the 10 MB
  set) too, never `block_on` at boot.
- Before a reboot, an upgrade (kexec) or a shutdown, the ring's pending batch is written and
  the disk flushed, beside the leases (the action path in `svc`, `Disk::shutdown`).

## 5. Where p3 comes from

### 5.1 New installs

- The **installer** (docs/install.md) writes the image, then sets MBR entry 3 to the rest of the
  target (from the end of p2, aligned to 1 MiB, to the end of the disk less the 33 sectors it
  already zeroes for a stale GPT backup, at most 2 TiB) and writes the `LEATDATA` header. The
  installer already has the user's confirmation for the whole disk.
- `build-image.sh` images (an SD card written with `dd`) do not know the card's size: they come
  without p3, and the CLI adds it (§5.2). The image tools (`tools/leatstore`) learn to show
  and check a p3 (`leatstore data show`), for tests and inspection.

### 5.2 Existing installs: `storage data create`

On the console or over the CLI, on the running router:

1. Shows the store's disk, its partitions and what it would create (`p3 0xda 29.9 GB from
   80 MiB`), and asks for confirmation (typed, as the installer does).
2. Refuses unless MBR entries 3 and 4 are empty, the free space starts after the last partition
   and holds at least 16 MiB, and the disk is not read-only.
3. Writes the format (headers, empty areas) into p3 first, then the one MBR sector with the new
   entry (LBA only, CHS fields `fe ff ff`), and reads both back.

The MBR write is the only change to a sector that matters for booting. It is one sector that
the disk writes whole, and the entries for p1 and p2 are written back unchanged, so a power cut
leaves either the old or the new table; with the format already in place, the new table is
usable at once. `storage data status` shows the partition, its areas and their use;
`storage data format` starts it again (confirmation). Both are also on the web interface
(System, "Disk usage"; `POST /api/storage/data/…`, §4 as built).

Carry and reflash (`apu-reflash.sh`, `install_keep`): p3 is **not** carried; the new disk gets
its own empty p3 and fetches again.

## 6. The blocklist set (first user)

One `blocklst` blob record: the set's keyed hashes, the list masks, the hash key, and per list
its URL, ETag, Last-Modified and time of the last success (payload version 1).

- **Saved** after every build that changed the set (normally once a day; 304s change
  nothing).
- **Loaded at boot** in `svc` once p3 is found, before the WAN is up: blocking works from the
  first query. Lists whose URL is no longer in the config are dropped while loading, new ones
  are fetched as usual.
- **Refresh:** the stored ETag / Last-Modified make the first fetch after boot a conditional
  GET, mostly a 304.
- A record that fails its CRC or has an unknown version is ignored (fetch as without p3).

## 7. The log (second user)

The kernel log (what `println!` sends to the console and pstore), written to the `log` ring in
batches of 64 KiB or every 5 minutes, whichever comes first, plus at shutdown, reboot and
upgrade. With wall-clock time on each line once the clock is set. Readable on the mgmt page
(newest first, paged) and with `log disk [N]` in the CLI; a crash's last lines stay in pstore
as today (the panic path does not write to disk).

At about 1 MB a day on a quiet router, 1 GiB holds years; a noisy day is bounded by the batch
rate. Wear: a 64 KiB batch every few minutes is far below what an SD card or SSD tolerates,
and the disk health page (M19) shows SSD wear.

As built (step 6):

- Batches (`config_store::logfmt`, host-tested, fuzz `data`): a header line `#leatos-log v1
  kind=boot|lines boot=N build= arch= uptime_ms= unix_ms=|- lost=`, then the log text as
  printed (`[uptime] ` stamps). A boot's number is its boot batch's `seq`. Readers turn each
  stamp into UTC from the batch's uptime / Unix pair (lines before SNTP get their time too, as
  long as the batch was written after it); without it the stamps stay.
- Writer (`datapart`, in `svc`): the boot batch (the boot log, up to 32 KiB) once boot is over;
  then the RAM log's new bytes (`console::log_since`, a running byte count) as one batch once
  32 KiB wait (the RAM log holds 64 KiB) or 5 minutes passed, whole lines only; before a
  reboot, an upgrade or a power-off everything left (after the leases). Bytes the RAM log
  dropped (or `log clear`) before they were saved are counted in the next batch (`lost=`). A
  failed write waits 5 minutes. A partition just created or formatted gets this boot's boot
  log, then the lines from then on. CLI output is not logged, so not saved.
- The store keeps each ring's block scan (`RingScan`), updated by appends: a reading needs no
  scan. `ring_read(name, before, max_bytes)`: newest first, blocks holding only newer batches
  skipped (`RingRead::skip`), the others read whole.
- Reading: `log disk [N]` (the last N lines, all boots), `GET /api/log/disk[?before=SEQ]`
  (pages of about 128 KiB, `older` names the next), the Logs page's "Saved on disk" view (no
  following: read on request, "Older" for more), `leatstore data batches IMG [--text]`.
- `log mark <text>` puts a line into the log (and so onto the disk): for tests and changes.
- data-test run 1: a mark before a reboot, batches 1 (boot log), 2 (the lines, with the mark),
  3 (the next boot), `log disk` lists them in order, a mark after the reboot not yet; 1b: boot
  3's batch torn: dropped, written again as 3, the mark still listed.

## 8. Tests

Host: `cargo test` for the header (two copies, generation), blob areas in p3, the ring (wrap,
torn batch, stale lap, full blocks), MBR entry creation (refusals, alignment, 2 TiB cap).
Fuzz `data`.

QEMU, `data-test.sh` (also x86_64, `QEMU_STORE_BUS=ahci`, `=nvme`; not `sd`: needs 2^n images):

1. a disk without p3: `storage data create`, confirmed, makes it; a reboot finds it;
2. blocklist set saved, reboot with the WAN held down: a listed name is blocked before any
   fetch (needs `LAB_BLOCK`'s list server, docs/dns-blocklists.md §7);
3. log lines written before a reboot are listed after it, in order;
4. `install-test.sh` checks the installed disk has p3 with a valid header.

Disk errors (`scripts/disk-error-test.sh`): one unreadable header copy: the other is used; an
unreadable part of the log ring counts as empty (after 8 the ring is not used). A history that the
disk does not read is not saved over until a restart reads it or it is deleted. After a format
that failed, what is on the disk then goes on being used.

Negative controls:

- p3's headers corrupted (`leatstore corrupt`): the router boots, runs without p3, says so, the
  store and config are untouched; blocking waits for the fetch (fail-open);
- a torn ring batch (written half): the batch is dropped, earlier ones are listed, the next
  write follows the last good one;
- `storage data create` with entry 3 in use, or no free space: refused, MBR unchanged (hash of
  sector 0 before and after);
- a kernel from before M22 (the boot partition's golden kernel) on a disk with p3: boots with
  the store as before, p3 untouched (hash of its header).

`store-test.sh`, `persist-test.sh` and `upgrade-test.sh` must stay green (the store probe, kexec
with a pending ring batch).

## 9. Steps

| Step | What | Done when |
|---|---|---|
| 1 ✅ | `crates/config-store`: data header, blob areas in p3, ring areas; fuzz `data`; `leatstore data show` | host tests, fuzz |
| 2 ✅ | Kernel: find p3 on the store's disk, read / write in `svc`, status; `storage data status` | a p3 made by `leatstore` is found and used in QEMU |
| 3 ✅ | `storage data create` / `format` (MBR entry, confirmation) | data-test 1 and its controls |
| 4 ✅ | Installer creates p3 | install-test (also sd, ahci, nvme, UEFI) |
| 5 ✅ | Blocklist set saved and loaded (needs M21 step 3) | data-test 2 |
| 6 ✅ | Log ring: batches, flush on shutdown / reboot / upgrade, mgmt page, `log disk` | data-test 1, torn-batch control 1b |
| 7 ✅ | apu4: `storage data create` on the mSATA, a week with blocklists and the log | set loaded at boot, log across reboots, no store change |

Later: metrics history (a ring per series), packet captures to disk, TRIM of freed blocks.
