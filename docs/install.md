# Installer: LeatOS installs itself from a USB stick or ISO (plan)

Status (2026-12-03): done. Steps 1–4 in QEMU (module, heap carve-out, image format; install
mode, the installer ISO, `scripts/install-test.sh`; the AHCI driver; the store ID); step 5 on
the apu4: moved from its SD card to an mSATA with config and leases (§3.6, below). Roadmap M16.

Today LeatOS is installed by flashing `target/apu4/leatos-apu4.img` (`scripts/build-image.sh`) to
an SD card on the Mac; a Proxmox VM gets the same image with `qm importdisk`
(docs/proxmox.md §3). Neither works for an mSATA SSD inside the apu4 or for a VM created from
the Proxmox GUI. The goal: one **hybrid ISO** that boots as a CD-ROM in a VM and, written to a
USB stick, on the apu4; LeatOS then writes itself to the internal disk.

## 1. Choice: LeatOS installs itself (no Linux live system)

Considered and rejected: an Alpine live stick that runs `dd`. It needs no kernel code to
install, but LeatOS still needs AHCI to *run* from mSATA, and it adds a second OS to the
release (kernel, initrd, a musl `leatstore` build to keep the config).

Chosen: Limine on the ISO loads the LeatOS kernel **and the install image as a Multiboot2
module**; the kernel, booted with `install=1`, writes the module to a disk it has a driver for.

- **No USB, CD or ISO 9660 driver in LeatOS.** SeaBIOS reads the medium (int13 / El Torito);
  the image is in RAM when LeatOS starts.
- **The install medium can never be the target**, nor be mistaken for a store: LeatOS cannot
  see it.
- Targets: virtio-blk (Proxmox `virtio0`, works today), SD (`drivers::sdhci`, works today),
  AHCI (apu4 mSATA and SATA, Proxmox `sata0`: new driver, §3.1).
- On Proxmox the ISO is uploaded to the host's ISO storage and attached as the VM's CD drive;
  no shell on the host needed.

## 2. Flow

1. SeaBIOS boots the ISO (CD in a VM, USB stick on the apu4). Limine entry "LeatOS installer":
   `protocol: multiboot2`, `path: boot():/boot/leatos`, `module_path: boot():/boot/install.lin`,
   `cmdline: install=1` (+ `--install-args`).
2. LeatOS discovers the module (§3.2), checks its hash, starts only the console and the disk
   drivers: no datapath, no services, no WAN. A box mid-install never forwards traffic.
3. The console lists each disk with its PCI address, model, size and partitions
   (`  00:01.0  virtio-blk 128 MiB, p1 0x0c 63 MiB, p2 0xda 64 MiB`). The user types the
   target's **PCI address**; anything else aborts. `install_target=<PCI address>` skips the
   prompt (unattended, tests). The PCI address, not a serial: every disk has one, virtio-blk
   and SD cards do not always have a serial.
4. If the target has a store, its current `config` record is read and kept (§3.4).
5. The image is written (§3.3), read back and compared, flushed.
6. The kept config is stored in the new store; "done. Remove the install medium" and a reset
   after 5 s. A medium left in boots the installer again, which writes nothing without step 3
   (`install_target=` on a medium left in would install again: for tests and one-off use).
7. Any stop before the first write ends in `install: <why>: nothing written`; a failure after
   it in `install: FAILED: …` (run the installer again). Then the installer waits for a reset.

## 3. Work

### 3.1 AHCI driver (`drivers/ahci.rs`)

- PCI class 01:06, ABAR = BAR5 mapped with `mm::mmu::map_device`, registers through
  `mmio::Region`, unsafe confined to the module.
- Init: `GHC.AE`, per port COMRESET and spin-up, `IDENTIFY DEVICE` (model, serial, LBA48
  capacity); only ATA disks (signature 0x101), ATAPI ports are skipped.
- DMA memory from `mm` for the command list, FIS receive area and command table (PRDT).
- Commands: `READ DMA EXT`, `WRITE DMA EXT`, `FLUSH CACHE EXT` (a real flush, unlike the SD
  card; the store's two flushes per record use it). Polled, one command in flight, every wait
  yields, the buffers stay with the driver until the command completes (as virtio-blk).
- `Disk::Ahci` beside `Virtio` and `Sd`: the store, persistent upgrades and the probe lines in
  `/api/status` work unchanged.
- QEMU: q35 has ICH9 AHCI built in; aarch64 `virt` gets `-device ahci`.
  `QEMU_STORE_BUS=ahci` for store-, lease-, cli-, upgrade- and persist-test.
- apu4: the FCH SATA controller (expected at 00:11.0, AHCI mode) and the mSATA port: to check
  on the hardware as the SDHCI was (docs/config-and-storage.md §7).

Useful without the installer: an mSATA flashed in a USB adapter on the Mac with the normal
image boots and keeps its store on the mSATA.

Done in QEMU (2026-11-28), as above, plus:
- No COMRESET on a port whose PHY sees no device (`DET` = 0 after 50 ms): q35's built-in
  controller has six ports, and a 1 s link wait each slowed every boot by seconds (the smoke
  test's two-boot watchdog case timed out). `DET` = 1 (device, no link) gets the COMRESET.
- `Disk::open` gives one disk per port, named `<PCI address>/<port>` (`00:1f.2/0`): the name in
  the store probe lines and the installer's list, and what `install_target=` takes. ATAPI
  devices are listed as `ATAPI (CD/DVD): not used` (q35 has an empty CD drive by default).
- The installer skips a disk that holds its own ISO (ISO 9660 volume ID `LEATOS_INSTALL` at
  byte 32768): an ISO on a SATA disk is visible to LeatOS, a USB stick or a CD is not.
- `Disk::flush` is async (FLUSH CACHE can take seconds on a disk).
- Tests: `QEMU_STORE_BUS=ahci` (store image on port 0 of a `-device ahci`, as Proxmox attaches
  `sata0`): store-, lease-, cli-test on aarch64 and x86_64, persist- and install-test pass;
  the installed SATA disk boots through SeaBIOS (`QEMU_DISK=store`) and finds its store.

### 3.2 Multiboot2 module

- `platform/multiboot2.rs` parses tag 3 (`mod_start`, `mod_end`, string) into `BootInfo`.
- **The module lies in RAM the memory map calls available**, and `parse` merges that RAM into
  the region after the kernel that becomes the heap. The module range must be cut out of it
  (or the region must end below it) before `heap::init`, else the heap overwrites the image.
  Proof in the test: the hash check of §3.3 runs after the heap is in use.
- PVH (`-kernel` in QEMU) has modules too (`modlist_paddr`): the same `BootInfo` field, so
  `-initrd` can feed the installer in quick tests.
- Done (2026-11-28): `BootInfo.module`, `mm::heap::region` (since 2026-11-30 `regions`: every
  gap around the kernel and the module; at first: the larger side of RAM around the
  module, whole pages), `mmu` maps it read-only, `mm::heap::module`; `install::check_module`
  logs `install image : ok …` or `invalid (…)` after the heap and the packet pool are in use.
  Seen in QEMU: **Limine puts the module right after the kernel** (the heap went above it),
  QEMU's `-initrd` at the top of RAM (the heap and staging below it). Negative controls: a
  flipped byte → `invalid (SHA-256 mismatch)`; `module_carve=0` under Limine → the heap
  overwrites the module, `invalid (not an install image (magic))`. Quick test:
  `QEMU_EXTRA="-initrd img.lin" scripts/qemu-run.sh <x86_64 ELF>`.

### 3.3 Install image format (`crates/boot-image` or a new `crates/install-image`)

The raw image is 128 MiB (80 before 2026-12-26) of mostly zeros; the module is a
list of extents instead:

- Header: magic `LEATINST`, version, target size needed, SHA-256 of everything after it.
- Extents `(lba, sectors, data)` in ascending order; every sector of the image **not** listed
  is written as **zeros**, not skipped. Reason: an old LeatOS record on a reused disk has a
  valid CRC; left in a store slot it could be taken as current.
- Also zeroed: the last 33 sectors of the target (a backup GPT from a previous OS would confuse
  Linux and some firmware).
- Sans-IO parser (`#![forbid(unsafe_code)]`), host tests, a fuzz target `install_image`.
- Done (2026-11-28): `crates/install-image` (`build`, `parse`, `Image::plan`; host tests flip
  every byte, forge tables with valid hashes; fuzz target `install_image`), `leatstore
  install-image <raw> <out>` (checks that the plan reproduces the raw image). An 80 MiB apu4
  image with a debug kernel: 5 extents.
- Built by `scripts/build-image.sh --iso [--install-args "…"]` (done 2026-11-28,
  `target/apu4/leatos-install.iso`): the normal image (all of its options apply: `--config`,
  `--cmdline`, `--mgmt-pass`, …), converted to the extent format, plus a Limine **hybrid ISO**
  (`xorriso -as mkisofs` with `--protective-msdos-label -partition_offset 16`, so `limine
  bios-install` accepts the MBR; `brew install xorriso`) with the kernel and the module. One
  entry; a second one that chainloads the internal disk (a forgotten stick still gets the
  router up) is not done.

### 3.4 Install mode in the kernel (`install.rs`)

- Boot arguments `install=1`, `install_target=`, `install_keep=0`, `install_data=0`
  (docs/boot-arguments.md).
  `kmain` calls `install::run` right after PCI, before any store is opened or stored kernel
  entered; no watchdog is armed.
- Target checks: big enough, not read-only, confirmed (§2 step 3).
- **Keeping the config:** before writing, `store::probe` on the target alone; its current
  `config` record is held in RAM and, after the
  image is written, stored with `Store::write_record` in the new store (a newer seq than the
  image's seeded config). The install stops with nothing written, and `install_keep=0` goes on
  without the config, when it is an **unconfirmed trial** (which of the two the user wants is not
  the installer's to guess; or confirm or revert it), when it **does not read** (the partition
  table, the store header or a slot: the other slot may be older) and when this kernel **does not
  understand** it (a newer version, an unknown setting: an ISO older than the router). A store
  whose header reads but is not valid keeps nothing, or an interrupted install could not be
  repeated. The UniFi devices' keys (docs/unifi-devices.md §7) and the clients kept away from an
  access point are kept as well.
  Leases, trials and stored kernels are not kept: the new boot partition
  kernel is the installed version. `install_keep=0` installs with the image's config (or
  defaults). A blank target keeps nothing: moving a router to a new disk carries its records
  in the ISO instead (§3.6).
- **Data partition** (docs/data-partition.md §5.1): after the image (and a kept config), the
  rest of the disk becomes p3, planned and written as `storage data create` does (format,
  then the MBR, read back). The whole disk was confirmed already, so no second prompt. It is
  expendable: when it cannot be made (too little space, a write error) the installer says so
  and still finishes, unless the first sector no longer holds a good MBR (written again once);
  `install_data=0` makes none. Never carried (`--carry` neither).
- **Exception to "the kernel never formats"** (docs/config-and-storage.md, Safety): only with
  `install` on the command line, a module whose hash checks, and the confirmation. That
  section names this exception.
- **A failure after the first write** starts everything over, 3 times in all, while what was kept
  is still in RAM; after that the message says that the old config is lost.
- The installer's own medium (an ISO 9660 descriptor `LEATOS_INSTALL` in sector 64) is not
  offered, unless the disk was partitioned since: the ISO's partition begins at that sector.
- Progress on the console every 16 MiB; the read-back compares against the module, not
  against what was sent. Waiting for input polls the console every 20 ms (`block_on` spins: one
  core busy while the prompt waits).

### 3.5 Which store (needed once two disks can hold LeatOS)

`store::open` takes the first disk in PCI order with a store. With LeatOS on the SD card and
the mSATA, AHCI (00:11) wins over SD (00:14.7): Limine may boot the SD's kernel while
`upgrade::boot` enters a trial from the mSATA's store, and saves land there. The store header
has no identity to tell them apart.

- A random **store ID** in the store header (`leatstore format`, and the installer when it
  writes a store), a version bump in `crates/config-store` (fuzz target `store`).
- The generated `limine.conf` passes `store_id=`; the probe uses only that store. Without
  `store_id=` the old behaviour stays, with a warning when more than one store is found.
- Do this together with the AHCI driver, before any apu4 has LeatOS on two disks.

Done in QEMU (2026-11-28), with two changes to the plan:
- **No layout version bump:** the ID is a u64 in header bytes 280..288, which every earlier
  header has zero (0 = no ID), under the same CRC. A bump would make every kernel from before
  it (a rollback target, the golden kernel of an older boot partition) refuse the store.
- **The installer keeps the image's ID** instead of writing a new one: the ID is also in the
  image's `limine.conf` on the FAT partition, which the installer would have to rewrite. Two
  disks from one ISO in one machine would then share an ID, so the installer **refuses** a
  target when another disk there already holds a store with the image's ID ("build a new ISO").
  Every `build-image.sh` run formats a new store, so a new ID.
- `build-image.sh` formats the store before writing `limine.conf`; both entries get
  `store_id=`. `leatstore id <img>` prints it, `show` and the boot log name it.
- `store::open` probes every disk now (it stopped at the first store). `store_id=` that no disk
  has, or that is not an ID: no store (defaults), said in the log: a foreign disk's store is
  never used in its place. Without `store_id=` (the apu4's current SD card, QEMU `-kernel`
  boots): the first store, `WARNING: N stores found` when there are several.
- Tests: `store-test.sh` "two stores" (a second virtio-blk later in PCI order: without the ID
  the first + warning, the second's ID → the second, an unknown or bad ID → no store);
  `install-test.sh` "twice" (refused, both disks unchanged) and the installed disk boots
  choosing its store by `store_id=`.

### 3.6 Moving a router to another disk (SD card → mSATA)

The installer reads only the target. To move the apu4 from its SD card to a blank mSATA with
its config (secrets included, which `GET /api/config` leaves out) and DHCP leases, the ISO's
image carries them (2026-12-03):

1. Power the apu4 off, take the SD card out: `scripts/apu-reflash.sh backup diskN` (also the
   rollback: the card itself is not changed).
2. `scripts/build-image.sh --mgmt-pass --iso --carry target/apu4/card-<time>.img`: the image's
   store gets the backup's current config (validated by this kernel's schema) and leases (raw,
   with their version), as `apu-reflash.sh carry` does for a card. The ISO then holds secrets
   (mode 600; wipe the stick afterwards). `--mgmt-pass` replaces the carried web password;
   leave it out to keep that one, if the old config has one (not `mgmt_pass=`).
3. `dd` the ISO to a USB stick, boot the apu4 from it **without the SD card**, type the
   mSATA's address (`00:11.0/0`); "config: none to keep" is right: the carried one is in the
   image. Remove the stick; the apu4 boots the mSATA.

Stored kernels are not carried (the installed kernel is the boot partition's). The SD card
with its old store stays the rollback; with both in, SeaBIOS boot order decides, and each disk
uses its own store (`store_id=`, §3.5). Test: `install-test.sh` case `carry`.

## 4. Tests (`scripts/install-test.sh`)

QEMU q35 under TCG, SeaBIOS, the ISO as a CD (`QEMU_CDROM`, as Proxmox attaches it) and as a
disk (`QEMU_DISK`, what a USB stick is to the BIOS), target virtio-blk (default, ~1 min) or SD
(`QEMU_STORE_BUS=sd`, ~4 min); x86_64 only (aarch64 has no SeaBIOS). Done 2026-11-28, both
buses pass:

| Case | Checks | Negative control |
|---|---|---|
| fresh | 0xff target: written + verified, image's config stored, a gap zero, sectors past the image still 0xff, last 33 zero; boots from the disk (`QEMU_DISK=store`, virtio only) with its config | – |
| wrong | – | an address not listed typed → nothing written, target hash unchanged |
| keep | another config carried over; a planted leases record gone | – |
| trial | – | unconfirmed config trial on the target → nothing written, hash unchanged |
| unattended | `install_target=` + `install_keep=0`: no prompt, the image's config wins | (the keep case) |
| carry | `--carry BACKUP` ISO, blank disk: BACKUP's config + leases (bytes, version) | fresh: no leases |
| corrupt | – | one byte of the ISO's module flipped → SHA-256 mismatch, nothing written |
| stick | the ISO boots as a disk; the installer offers no disk (never its own medium) | – |

Disks that fail or hold something odd: `scripts/install-error-test.sh` (docs/lab-tests.md), a
small install image through QEMU's `-kernel` / `-initrd`, all cases in under two minutes.

Not in the script: module vs heap (§3.2; `module_carve=0` control, by hand); a real USB stick
(`qemu-xhci` + `usb-storage`, booted by hand 2026-11-28: SeaBIOS boots it, same result as
`stick`). AHCI targets (`QEMU_STORE_BUS=ahci`, ~2.5 min) pass since step 3; on q35 the `stick`
case's disk sits on the built-in AHCI controller and is skipped as the install medium. To come
with step 4 (done): two stores with and without `store_id=` (store-test), the same ISO twice
into one machine (install-test `twice`).

On the hardware: apu4 boots the stick, installs to the mSATA, boots from it without the stick;
SeaBIOS boot order (USB before mSATA?) noted here. Proxmox ✅ (2026-12-02, docs/proxmox.md
§3): the ISO as CD behind an empty `virtio0`, installed, the disk boots (q35 + OVMF, i440fx +
SeaBIOS).

## 5. Steps

| Step | Size | Gives |
|---|---|---|
| 1. Module tag + heap carve-out, extent format crate ✅ (QEMU, 2026-11-28) | 2–3 days | image in RAM, checked |
| 2. Install mode on virtio-blk / SD, `--iso`, `install-test.sh` ✅ (QEMU, 2026-11-28) | ~1 wk | **Proxmox install from ISO** |
| 3. AHCI driver + `QEMU_STORE_BUS=ahci` tests ✅ (QEMU, 2026-11-28) | 1–1.5 wk | mSATA / `sata0` as boot + store |
| 4. Store ID + `store_id=` ✅ (QEMU, 2026-11-28) | 2–3 days | safe with two LeatOS disks |
| 5. apu4: AHCI at 00:11, USB stick install to mSATA, boot order ✅ (2026-12-03, below) | — | hardware check |

Step 2 serves Proxmox (M13 step 7) without AHCI; steps 3 and 4 go together before the apu4
gets an mSATA install.

## 6. Open questions

- UEFI: Proxmox `bios: ovmf` and newer boards. **Done** (2026-11-30, docs/uefi-and-pie.md §3.1):
  `build-image.sh --iso --uefi` adds a FAT image (`boot/efi.img`: `leatos-efi`, the kernel,
  `install=1`, the install image as `\boot\module`) as the ISO's El Torito EFI entry and as a
  partition (USB sticks); the image it installs carries `leatos-efi` too, so the target boots
  on BIOS and UEFI. `LEATOS_BOOT=uefi scripts/install-test.sh` runs every case under OVMF.
- Does SeaBIOS on the apu4 boot a hybrid ISO from USB as well as a plain MBR image? **Yes**
  (2026-11-28): with the stick in, SeaBIOS boots it first, Limine shows "LeatOS installer".

On the apu4 (2026-11-28): FCH SATA `00:11.0 1022:7801 class 01.06`, AHCI 1.3, 2 ports (port 0 =
the "mSATA / mPCIe 3" slot, port 1 = the SATA connector). The Transcend TS16GMSA370 in the mSATA
slot links at 6 Gb/s but never sends its signature (TFD 0x80, SIG 0xffffffff) to LeatOS, SeaBIOS
("No bootable device") or Linux (OpenWrt: `ata1: COMRESET failed ... reset failed, giving up`),
also after reseating: a faulty SSD. An ADATA SU800 on port 1 works under Linux. The driver now
logs each recovery step with the port's registers (`ahci port N ...: TFD .. SSTS .. SERR ..`).

On the apu4 (2026-12-03), with a new mSATA (`G5RM3G032-M`, 30533 MiB) and the §3.6 procedure:
the installer listed it as `00:11.0/0 ... no MBR` (SD slot empty: `NoCard`), wrote and verified
80 MiB, and reset. With the stick still in, SeaBIOS then booted the mSATA ("Booting from Hard
Disk", the installed Limine menu), not the stick; on 2026-11-28 the stick came first because the
faulty SSD was not bootable. Remove the stick anyway. The installed disk: store found by
`store_id=`, the SD card's config, 42 of 42 leases and the WireGuard key carried, PPPoE, the
IPv6 /60 and DoT up within a minute of plugging in.
- Install over the network instead (upload the image to a running LeatOS and pick the target
  disk) reuses §3.3 / §3.4 without a stick: later, if wanted.
