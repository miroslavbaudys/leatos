# Kernel upgrades

Two ways to replace the running kernel over the network (both rely on `arch::kexec`: x86_64
and, since M18 step 5, aarch64 — docs/uefi-and-pie.md §3.2):

| | In RAM | Persistent |
|---|---|---|
| Request | `POST /api/upgrade` | `POST /api/upgrade/persist` |
| Script | `scripts/upload.sh` | `scripts/upload.sh --persist` |
| Written to the disk | nothing | the kernel, into the store's `images` area |
| After a power cycle | the boot partition's kernel | the stored kernel |
| Bad kernel | a power cycle recovers | rolled back automatically |
| Command line | the current one, or `X-Cmdline` | the boot partition's (Limine), `X-Cmdline` refused |

The in-RAM upgrade is the development loop. The persistent upgrade replaces
reflashing the disk for every new kernel.

## 1. Pieces
- **Boot partition kernel** (`/boot/leatos` on the FAT partition, started
  by Limine, or by `leatos-efi` under UEFI): the **loader** and the last
  fallback. The kernel never writes the FAT partition, so this kernel changes only when the card is
  reflashed (`scripts/build-image.sh`). It must already contain the loader
  (any kernel from this change on does).
- **`images` area** of the store (docs/config-and-storage.md §2): two
  slots, A and B, 31 MiB each on the 64 MiB store partition of an install since
  2026-12-26 (an upload may be 16 MiB, half the staging area), 7 MiB on an older 16 MiB one (a
  release kernel for aarch64 is 6.4 MB without symbols, 2026-12-26). A record's payload is the
  kernel ELF (record schema version 1, `upgrade::IMAGE_FORMAT`), with the
  record's CRC-32 over it. Writes follow the store's rules: the slot
  that is not current, payload first, header last, read back, so a power
  cut while storing leaves the previous kernel.
- **Trial flags** in the record header, as for config trials: bit 0 trial,
  bit 1 booted.

## 2. Boot
Every boot starts the boot partition's kernel. In `kmain`, after PCI and
the store are up and the hardware watchdog is probed and armed, but
before the config is loaded and before any NIC is brought up,
`upgrade::boot` decides:

| Boot argument `image=` | Meaning |
|---|---|
| (none) | this is the boot partition's kernel: act as the loader |
| `A:<seq>`, `B:<seq>` | entered by the loader from that record (added by the loader, with `image_trial=1` for a trial, else `=0`) |
| `ram` | entered by an in-RAM upgrade (added by `POST /api/upgrade`): no loading |
| `golden` | ignore stored kernels (recovery; the second Limine menu entry) |

As the loader, it reads the current `images` record:

| Current record | Action |
|---|---|
| none valid | boot itself |
| confirmed | read, check (`boot_image::parse`, Multiboot2 header), enter |
| trial, booted bit clear | set the booted bit (one sector), enter |
| trial, booted bit set | it never confirmed: erase it, look again (the previous record, or boot itself) |
| fails the checks | a trial: erase it, look again; a confirmed one: boot itself |

On a machine whose started cores cannot be stopped again (the Raspberry
Pi's spin table, no PSCI), `kmain` starts the other cores after
`upgrade::boot`, so the loader runs alone and can enter the stored
kernel; in-RAM upgrades are refused there (docs/raspberry-pi.md step 8).

Entering = copy the payload into the staging area, `upgrade::prepare`,
re-arm the hardware watchdog with its full timeout, then `upgrade::exec`
(the other cores are parked, the image is copied into place and entered
like a Multiboot2 loader would, with the same command line plus
`image=<slot>:<seq>`, and the loader's framebuffer, so the console stays on
the screen). The loader runs before `config::load`, so a config
trial is marked booted only by the kernel that will run it.

`/api/status` has `build` (git commit of the running kernel,
`kernel/build.rs`) and `image`: `source` (`boot partition (...)`, `store
(slot A, seq 3)`, `in-RAM upgrade`) and `trial` (`{seq, remaining_s}` or
`null`).

## 3. Upgrade and confirm
1. `POST /api/upgrade/persist` (Basic auth): the body is streamed into the
   staging area and checked as for the in-RAM upgrade (`X-Image-CRC32`,
   ELF and Multiboot2 checks). Then the services task writes it to the
   `images` area as a trial record and the router reboots (firmware
   reset, so the whole boot path is tested: firmware, Limine, loader).
2. The loader marks the trial booted and enters it. The new kernel shows
   a banner with a countdown (`trial_secs`, default 120 s).
3. `POST /api/upgrade/confirm` clears the flags: from now on the loader
   enters this kernel at every boot. `scripts/upload.sh --persist`
   confirms only once the router runs **the record it just stored** (the
   trial's seq matches the upload's answer) **and that trial has stayed
   up for `--stable-secs`** (default 30 s) with no reboot in between: the
   kernel booted, has a network, serves the web interface and did not
   crash right after. Answering once is not enough: a kernel that
   crashes a few seconds after its web interface comes up (a
   `fault-panic` test kernel does) would otherwise be confirmed and then
   reboot forever, until the Limine `image=golden` entry is chosen.
4. `POST /api/upgrade/revert`, or no confirm within `trial_secs`: the
   trial is erased and the router reboots into the previous kernel.

The next persistent upgrade goes into the other slot, so the last
confirmed kernel always stays until a newer one is confirmed.

While a trial kernel runs, refused with 409: another upgrade (in RAM or
persistent), config saves (web and serial console), and a persistent
upgrade while a config trial is pending. A newer kernel could store a
config the kernel a rollback returns to cannot read
(docs/config-and-storage.md §4), and two trials at once could revert
each other's previous record.

## 4. What a bad kernel does
| Failure of the trial kernel | Recovery |
|---|---|
| panic, exception | `fatal` resets → booted bit set → rolled back |
| triple fault | CPU reset → rolled back |
| hang, any core | cross-core watchdog or the hardware watchdog resets → rolled back |
| hang before its watchdog starts | the hardware watchdog the loader armed (the probe keeps a running timer running) |
| boots, but no network or web interface | nobody confirms → reboot after `trial_secs` → rolled back; without a network card `upgrade::spawn_deadline` does it |
| boots, but cannot read the store | it cannot find its record, so nobody can confirm it → the same reboot (also when an older loader gave no `image_trial=`) |
| the command line has no room for `image=` (1024 bytes) | not the kernel's fault: not entered, the trial is left alone |
| power cut, reset by hand | booted bit set → rolled back |
| power cut while it is stored | header written last → the previous kernel |
| corrupt record | CRC fails → the previous record, or the boot partition's kernel |

Not covered: a kernel booted with `watchdog=0` that hangs stays hung
until a power cycle (which then rolls it back). A kernel that confirms
itself is not possible: only a request confirms.

## 5. Recovery
- Limine menu (serial, 3 s timeout): the second entry adds `image=golden`
  and boots the boot partition's kernel without looking at the store.
- Reflashing the card (`scripts/build-image.sh`) wipes the store, stored
  kernels included.

## 6. Hardware watchdog across kernels
Probing the watchdog (i6300esb, AMD FCH) never stops a timer the previous
kernel left running; it reloads it. `watchdog::arm_early` arms it right
after the probe (also on normal boots: a hang while bringing up the NICs
resets), the loader re-arms it right before the jump, and
`watchdog::start` arms it for good once the boot is done. With
`watchdog=0`, `start` stops a timer the previous kernel left running.
The hardware's "that reset was mine" flag is cleared only by `start`, so
the kernel that the loader enters still says `last reset: by the watchdog`
(needs a loader, the boot partition's kernel, newer than 2026-12-30).

**Devices across kernels.** The next kernel is copied over this one and
takes the rest of RAM for its heap, so no device may still own DMA memory
of this one (security audit §5 item 12). Before the jump:
- In-RAM upgrade: `svc` drops the store (AHCI port engines off, NVMe
  disabled, virtio reset: `Drop` on each driver), the datapath drops the
  NICs, the guest agent and virtio-rng.
- Loader (`upgrade::chain_load`): `Store::quiesce` (the disk that just
  read the kernel: `Disk::quiesce`, the same stop without dropping it).
- Both: `Pci::stop_bus_masters` clears Bus Master Enable on every
  endpoint function, so a device that did not stop in time cannot write
  either; the next kernel's drivers set it again, each after it has reset
  its device (`Pci::enable_bus_master`). One without a driver stays off, but
  for USB controllers (the firmware's keyboard emulation).

The next kernel shows it: its PCI line counts the endpoints it found with
bus mastering on at entry, and an AHCI port or NVMe controller still
running logs "running at entry". `upgrade-test.sh` and `persist-test.sh`
require "0" and none after every kexec; `kexec_quiesce=0` skips the stop
(their negative control).

## 7. Tests
`scripts/persist-test.sh` (x86_64, QEMU; `QEMU_STORE_BUS=sd` for the SD
card path): QEMU's `-kernel` plays the boot partition's kernel (every
reset boots it again).
- Empty store → the loader boots itself; refusals (401, 422 for garbage
  and for `X-Cmdline`, 409 for confirm without a trial) store nothing.
- Persistent upload → trial, booted bit set, 409 for config saves and
  upgrades during the trial, 401 for confirm without password; confirm →
  flags cleared, entered again after a reboot. An in-RAM upgrade from a
  stored kernel does not chain-load.
- Rollbacks, each with a validity check that the bad kernel was entered
  as a trial and failed as intended: a `fault-panic` kernel, a
  `fault-hang` kernel, no confirm, roll back now, QEMU killed during the
  trial. Each ends on the confirmed kernel with the trial slot erased.
- Negative controls: `image=golden` ignores stored kernels; a corrupt
  record → the boot partition's kernel; `PERSIST_TEST_CONTROL=no-confirm`
  makes the "entered again after a reboot" check fail.
- `scripts/enlarge-test.sh`: §8.

## 8. A bigger store on a disk in use
Run on a CM4 (eMMC) 2026-12-26: 3 s, then a restart from the new layout.
Routers installed before 2026-12-26 have a 16 MiB store, whose kernel slots hold 7 MiB.
`storage enlarge` on the CLI shows the change,
`storage enlarge yes` (within a minute) makes the store 64 MiB with slots of 31 MiB
(`config_store::enlarge`). Without a console: `POST /api/storage/enlarge` (password), then
`/api/storage/enlarge/confirm`.

It grows into the start of the data partition, 48 MiB of the `blocklst` area, of which a blocklist
set uses a few. The other areas keep their sectors on the disk; only their numbers in the data
partition's header change, as it starts later. Steps, each flushed and read back before the next:

| Step | What | Cut off after it |
|---|---|---|
| 1 | kernel slot B and the blocklist set copied to where they will be, sectors nothing uses | as before |
| 2 | the data partition's new header, there too | as before |
| 3 | the partition table: both partitions, one sector | bigger partition, the store in it as before |
| 4 | the store's header, one sector: bigger slots | done |

- After a cut, the command again finishes it. Older kernels, the boot partition's too, read both
  headers from the disk: nothing to reflash.
- The router goes on without a restart; DNS and DHCP are answered while it copies.
- **Refused**, with nothing written: a kernel trial waits; another partition is in the way; the
  disk ends too early; no free room behind the data partition's areas (a disk under about 1.4 GiB)
  or a blocklist set of more than 16 MiB.
- **The one risk**: a disk that damages sector 0 when the power fails while it is written leaves a
  router that does not start. The installer and `storage data create` write it the same way.
- **Tests**: `enlarge::tests` (cut off after every sector: all is read as before, and it can be
  finished), fuzz `data`, `scripts/enlarge-test.sh` (the cut after each step, then a boot;
  also with the loader of 2026-12-19, NVMe, x86_64).
