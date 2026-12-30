# UEFI boot and a position-independent kernel (plan)

Status (2026-11-30): steps 1 (x86_64 kernel position independent), 2 (`kexec` loads it
elsewhere: `kexec_base=`), 3 (aarch64 position independent, arm64 Image header), 4
(`leatos-efi` on x86_64, OVMF), 5 (`leatos-efi` on aarch64, AAVMF; aarch64 `kexec`) and 6
(installer ISO with EFI boot) done in QEMU. Step 7: the first aarch64 board is the Raspberry Pi
CM4 (2026-12-14, docs/raspberry-pi.md), started by the Pi's firmware from the flat Image, not by
`leatos-efi`; UEFI on real hardware is still open. Roadmap M18.

LeatOS is linked and loaded at one fixed physical address: x86_64 at 1 MiB
(`kernel/linker-x86_64.ld`, `relocation-model=static` in `.cargo/config.toml`), aarch64 at
`0x4020_0000` (`kernel/linker.ld`). Every loader we use today honours it: QEMU's PVH and ELF
loaders, Limine's Multiboot2 on BIOS, and our own `kexec`. Two coming platforms do not:

- **UEFI** (Proxmox `bios: ovmf`, newer x86 boards): the firmware owns the memory map and
  promises nothing at 1 MiB.
- **Real aarch64 hardware**: RAM starts at `0x0`, `0x4000_0000`, `0x8000_0000` or elsewhere,
  depending on the SoC, and the firmware (UEFI or U-Boot) picks the load address.

The goal: one kernel ELF per architecture that runs at any suitably aligned physical address,
and a small UEFI loader of our own for both architectures.

## 1. Decisions

### 1.1 Our own UEFI stub, not the Limine protocol

Considered and rejected: Limine's own boot protocol (one protocol for BIOS and UEFI, x86_64 and
aarch64, with Limine doing the relocation). As far as we know it wants a kernel linked in the
top half of the address space with its own higher-half direct map. That breaks VA == PA, which
`mm/dma.rs` (`DmaRegion`, `mmio_phys_to_virt`), `mm/mmu.rs` and every driver rely on, and it
ties LeatOS more tightly to one loader.

Chosen: **`leatos-efi`**, a small UEFI application (PE/COFF, targets `x86_64-unknown-uefi` and
`aarch64-unknown-uefi`, the no_std `uefi` crate from rust-osdev). It reads the kernel ELF and
the command line from the ESP, collects what the kernel needs from the firmware, exits boot
services, places the kernel at a free address and enters it. Limine stays the BIOS loader
(apu4, Proxmox SeaBIOS) unchanged.

### 1.2 The kernel relocates itself

Loaders only choose an address, copy the image there and jump. The kernel applies its own
relocations in `boot.S`, before any Rust code runs. One mechanism then serves every loader:
QEMU, Limine, `leatos-efi`, `kexec`, U-Boot `booti`, and firmware that jumps into an arm64
Image directly. `boot-image` does not need to apply relocations, only to accept the ELF.

The kernel is still linked at today's address. Loaded there, the relocation offset is 0 and
the relocation pass writes the same values back, so the existing boot paths and tests keep
working unchanged.

### 1.3 VA == PA stays

The kernel keeps the identity map; only the base changes. Linker symbols (`mm/sym.rs`) become
PC-relative and follow the image, and so does everything derived from them (heap start,
stacks, guard pages, the staging area, the module carve-out). The alternative used by Linux
x86 (fixed virtual address, any physical address) would avoid the relocation pass but break
VA == PA: more work, no gain for us.

### 1.4 One hand-off format on both architectures

`leatos-efi` hands over Multiboot2 boot information built by `boot_image::multiboot2` (memory
map, command line, RSDP, framebuffer, module), the same builder `kexec` uses today.

- x86_64: entered exactly like from a Multiboot2 loader (32-bit protected mode, paging off,
  `eax` = magic, `ebx` = info), so `_start32` and `platform/multiboot2.rs` serve UEFI as well.
  The switch from long mode down to 32-bit is the one in `arch/x86_64/kexec.S`; the stub and
  the kernel build the same source file.
- aarch64: entered per the arm64 boot protocol (`x0` = DTB, MMU off, image and DTB cleaned to
  the point of coherency) plus our own extension: `x1` = Multiboot2 info, `x2` = the Multiboot2
  magic. QEMU and U-Boot pass `x1` = `x2` = 0. With the info present its memory map wins over
  the DTB's `/memory` nodes (UEFI may leave those out, and it knows which memory the firmware
  keeps). `platform/multiboot2.rs` becomes arch-neutral for that.

## 2. The position-independent kernel

Measured 2026-11-30 on the x86_64 release build, compiled with `relocation-model=pie`:

| | today (static) | position-independent |
|---|---|---|
| `.text` | 3.97 MB | 4.00 MB (+0.8 %) |
| `.rodata` | 512 KB | 416 KB (jump tables become relative) |
| 32-bit absolute relocations in code | 18485 | 12, all in `boot.S` and the Xen note |
| 64-bit absolute relocations in data | 13101 | about 2574 (vtables, pointers in statics) |

Linking as PIE fails today only on the 12 32-bit absolute references in assembly. The Rust
code needs about 2.6k `R_*_RELATIVE` entries applied at boot: microseconds.

### 2.1 Link and linker scripts

- `relocation-model=pie` and `-pie` on both targets (x86_64 drops `relocation-model=static`;
  aarch64-unknown-none gets the flags in `.cargo/config.toml`), `-z text` so no relocation can
  land in `.text`, `--pack-dyn-relocs=relr` optional later (smaller table, same pass).
- `.rela.dyn` (and `.relr.dyn`) between `__rela_start` / `__rela_end` in the read-only area;
  `.dynamic`, `.dynsym`, `.hash` / `.gnu.hash` kept small and read-only; `.interp` discarded.
- **W^X must not regress.** In a PIE build vtables, jump tables the compiler leaves absolute and
  `&'static` pointers in constants move from `.rodata` to `.data.rel.ro` and `.got`. Those are
  written once by the relocation pass, then must be read-only. Done (step 1) by placing them,
  with the dynamic sections and `.rela.dyn`, **inside** `__rodata_start..__rodata_end`: the boot
  page tables are writable, `mm::mmu::init` maps the range read-only as before, so `mm` needed
  no change (`-z norelro`: no separate `PT_GNU_RELRO`). `isr.S`'s stub table moved from
  `.rodata` to `.data.rel.ro` for the same reason. `selftest::relro_self_test` checks at every
  boot that a constant holding a pointer lies in the range and points right; the smoke case
  `fault-relro` (`fault_wx=relro`) writes to it and must fault. Controls run: `.data.rel.ro`
  moved into `.data` fails both; the relocation pass skipped kills the boot before the first
  console line (the linker leaves the patched words zero: the pass runs at the link address
  too).
- The kernel ELF becomes `ET_DYN`. QEMU's PVH loader and Limine's Multiboot2 loader accept it
  (smoke test, both boot paths); `boot_image::parse` accepts it since step 1.

### 2.2 x86_64 `boot.S`

Done (step 1):

- `_start32` trusts no control bits of the loader: caches on (CR0.CD / NW off, also on the
  secondary cores: INIT keeps them), CR4 = PAE and the loader's MCE. LA57 goes off with that;
  under firmware with 5-level paging `leatos-efi` puts a PML5 above its own tables until then.
- `_start32` (32-bit, paging off, no stack from the loader) finds its own address with
  `call .Lhere; .Lhere: pop %ebx`, borrowing bytes 4..8 of the boot information as the stack
  (Multiboot2: reserved; PVH: version) and restoring them, as Linux does with its boot params.
  Every other address is `(sym - .Lhere)(%ebx)`: a PC-relative link-time constant.
- BSS clear, the boot page tables, CR3, `lgdt` (`gdt_ptr`'s base written first: its `.quad gdt`
  is a relocation applied only later) and the jump to `_start64` (`lret` to the computed
  address) all use that.
- `_start64`: `lea __stack_top(%rip), %rsp`, then the relocation pass over `__rela_start ..
  __rela_end` (only `R_X86_64_RELATIVE`; anything else prints `R?` on COM1 and halts), delta =
  `__kernel_start` (RIP-relative) − `__link_base` (linker-script `ABSOLUTE`), then
  `kernel_main`.
- The PVH note holds `__pvh_entry` = `ABSOLUTE(_start32)`: PVH (QEMU `-kernel`) loads at the
  link address, and references to absolute symbols need no relocation in a PIE.
- AP trampoline at 0x8000: `ap_tramp_cr3` (boot PML4), `ap_tramp_gdt` (the GDT's base) and
  `ap_tramp_entry` (far pointer to `ap_start64`) are filled in by `arch/x86_64/smp.rs` after the
  copy.
- Measured: 2624 relocations, all `R_X86_64_RELATIVE` (2571 into `.data.rel.ro`, 50 `.got`,
  3 `.data`); `.rela.dyn` 62 KB (RELR would shrink it, not needed yet).
- `kexec.S` is already position-independent (copied to scratch, RIP-relative).

### 2.3 aarch64 `boot.S`

Done (step 3):

- Build: `relocation-model=pie` + `-pie` (this target defaults to static). `-z notext` instead of
  x86_64's `-z text`: the target's precompiled `core` is not PIC and keeps absolute pointers in
  `.rodata` (debug builds; release LTO recompiles it), which become `R_AARCH64_RELATIVE` like the
  rest (debug: 11107 relocations, 107 into `.rodata`; release: 2518). The relocation pass parks
  on any entry that would write into `.text`, so code stays W^X from the first boot.
- `ldr xN, =sym` → `adr_l` (`adrp` + `add :lo12:`) for every symbol; `ldr =` remains only for
  constants and `__link_base` (a linker-script `ABSOLUTE`). The offset is stored in
  `kernel_load_offset` (`arch::load_offset()`).
- The relocation pass runs with the MMU off, after the BSS clear. Before the MMU goes on,
  `[__rodata_start, __data_end)` (patched data, `.data`, `.bss`, the boot table) is invalidated
  by line (`dc ivac`, line size from `CTR_EL0`) and the instruction cache with `ic iallu`: a
  loader that ran with caches on may have left stale lines there (QEMU never does).
- The early map: every 1 GiB block device memory, except the GiB holding the kernel and the one
  holding the DTB (`x0`, only when non-zero: QEMU's ELF boot enters with `x0` = 0, checked with
  the gdb stub, and mapping "the DTB's GiB" then made GiB 0, all of virt's MMIO, normal
  cacheable until `mm::mmu`; found by re-reading the assembly, no test could see it). After
  discovery `arch::mmu::boot_map_ram` makes the RAM bank's other GiBs normal
  (break-before-make), before the heap is set up on them. The old "RAM = 1–4 GiB"
  assumption is gone; `QEMU_MEM=4G` boots (it was documented as the limit).
- **arm64 Image header** at `_start` (`b primary`, `text_offset` 0, `image_size` =
  `__kernel_end - __kernel_start`, flags = little endian, 4 KiB pages, anywhere in RAM, magic
  `ARM\x64`, no PE header): `llvm-objcopy -O binary` gives an Image that QEMU `-kernel`, U-Boot
  `booti` and UEFI loaders take. As an ELF the entry is the same branch.
- **The DTB is kept out of the heap.** With an Image QEMU puts the DTB after the kernel (at
  `0x4800_0000`); U-Boot usually high in RAM. `BootInfo.bootargs` points into it, so the heap
  must not cover it: `BootInfo::keep` (aarch64: the DTB; x86_64: none) is left out like the boot
  module (`mm::heap::regions`: the heap takes the gaps around both) and mapped read-only.
- Smoke case `image`: the Image with `text_offset` 0x2000000 through QEMU's Linux loader boots
  at `0x4200_0000` (offset +0x1e00000), DTB at `0x4800_0000` outside the heap. Controls:
  `SMOKE_IMAGE_OFFSET=0` (link address) fails it; a `boot.S` that patches with offset 0 never
  prints a line.
- Not done here: 1 GiB blocks are too coarse for SoCs that put MMIO in the same GiB as RAM (§4):
  the early map needs 2 MiB blocks there.

### 2.4 `boot-image` and `kexec`

Done (step 2):

- `boot_image::parse` records `relocatable` (`ET_DYN`) and `align` (the largest `p_align`, at
  least 4 KiB; a `p_align` that is not a power of two or above 1 GiB is refused).
  `LoadPlan::rebase(lo, min, max)` moves every segment and the entry by the same offset: only a
  relocatable image, only keeping `lo % align`, only inside `[min, max)`. Host tests; the
  `boot_image` fuzz target rebases every accepted plan (inside the range, offsets and alignment
  kept, the same flat bytes).
- `upgrade::prepare` → `choose_base` → `boot_image::place`: default where the running kernel is,
  else the link address, else the lowest free 2 MiB step of all RAM (the Pi's is below the link
  address);
  `kexec_base=0x<hex>|random` (docs/boot-arguments.md) moves a relocatable kernel. The target
  ends below the staging area (which holds the copy source and the trampoline, so `kexec.S`'s
  "source above destination" holds unchanged) and below 4 GiB, and must be available RAM in the
  firmware's map and not reserved in the device tree (`arch::kexec::is_free_ram`). `random`: a
  random free 2 MiB step, never the link address or the running kernel's place. For a kernel that
  is not relocatable the argument is logged and ignored (its link address must be free as ever).
- `boot.S` stores its offset in `kernel_load_offset` (`arch::load_offset()`); the boot log prints
  `kernel : <start>..<end> (linked at …, offset +…)`.
- `upgrade-test.sh`: upgrade 1 at offset 0, upgrade 2 with `kexec_base=random` (first run: +82
  MiB) runs, gets DHCP and serves the API. Controls: `UPGRADE_KEXEC_BASE=` fails "runs
  elsewhere"; a `boot.S` that patches with offset 0 while running elsewhere dies with a #GP
  before its first console line (its vtables would point into the old kernel's copy).
- RAM below a moved kernel: unused at first (the heap started at `__kernel_end`); since
  2026-11-30 the heap takes every gap of the RAM bank, both sides of the kernel
  (`mm::heap::regions`; AAVMF, 256 MiB: 187 MiB of heap instead of 114). The staging area still
  needs one gap of 128 MiB above the kernel (the highest such; the copy runs downwards
  from it), so a random or high place can still leave a small VM without in-RAM upgrades.

## 3. `leatos-efi`

Workspace member `efi/` (binary `leatos-efi`, target `x86_64-unknown-uefi`, the `uefi` crate
0.41 with `alloc`, `global_allocator`, `panic_handler`; `cargo kbuild-efi`, `kclippy-efi`).
`#![deny(unsafe_code)]`; the unsafe operations (fresh pages as slices, the RSDP copy, the TSC,
`ExitBootServices`, the jump) are in `efi/src/raw.rs`, one per block. Its decisions live in
`boot-image` (sans-IO, host tests, fuzzed): `efi::place`, `efi::mb2_type`, `efi::merge`,
`multiboot2::build_info_into` (no allocation, with the module tag), `x86::identity_map_4g`
(shared with `kexec.rs`). The aarch64 build (`kbuild-efi-a64`) is step 5.

Done for x86_64 (step 4):

1. The firmware's 5-minute watchdog stays armed: it resets the machine if the stub hangs, and
   `ExitBootServices` disarms it. LeatOS arms its own hardware watchdog later, as before.
2. Reads `\boot\leatos` (the same kernel ELF Limine starts: one copy on the partition),
   `\boot\cmdline` (one line, written by `build-image.sh --uefi`, including `store_id=`), and
   `\boot\module` if present, from the partition it was loaded from. Load options are not used.
3. Collects the RSDP (configuration table, ACPI 2.0, else 1.0) and the GOP framebuffer (RGB,
   BGR or bitmask; Multiboot2 tag 8, 32 bpp).
4. **Placement** (`efi::place`): the start of the largest conventional region below 4 GiB, or
   the link address when it lies in that region (BIOS-like maps). Found under OVMF: 1 MiB is
   free, but only up to 8 MiB (OVMF keeps memory there), and the kernel's heap is the free RAM
   after it in its region: a kernel at its link address got 1 MiB of heap and panicked. The
   largest region gives it all (OVMF, 256 MiB VM: kernel at 24 MiB, 176 MiB heap + staging).
   `efi_base=0x<hex>|random` (stub option on the same command line, the kernel ignores it):
   `random` = a 2 MiB step in the lower half of the largest region, never the link address.
   The kernel is loaded (`flatten`) into pages allocated at that address before exiting.
5. `ExitBootServices` (the `uefi` crate retries once on a stale map key). Then no allocation
   and no firmware call: the final map's entries (at most 512) become Multiboot2 types
   (loader, boot services and conventional memory available; ACPI reclaim, NVS, unusable;
   everything else reserved), sorted and merged (`efi::merge`), at most 64 (the kernel keeps
   64). Runtime services are not used; `SetVirtualAddressMap` is not called.
6. The boot information is built into pages allocated before exiting, the identity tables and
   a copy of `kexec.S` (the kernel's trampoline, the same source file) next to it; then
   `cli`, CR3 = those tables, jump to the trampoline with length 0 (the kernel is in place):
   32-bit protected mode, paging off, `eax` = magic, `ebx` = info.
7. The stub prints the command line with `mgmt_pass=` / `pppoe_pass=` masked, as the kernel
   does (found by `upgrade-test.sh`'s "password masked" check).

**`kexec` after a UEFI boot** (`upgrade::choose_base`): the next kernel goes where the running
one runs (position independent), else the link address, else the lowest free 2 MiB step, always
checked against the memory map. Before, it went to the link address unchecked: after `leatos-efi`
that is the 7 MiB region (heap too small) and may even be firmware memory.

Tested (QEMU q35 + OVMF from Homebrew's QEMU, `QEMU_FIRMWARE=uefi`, TCG): `LEATOS_BOOT=uefi
scripts/smoke-test.sh` (every case; `efi_base=random`, the boot case checks that the kernel runs
where `leatos-efi` put it; control `SMOKE_UEFI_FIRMWARE=bios`: Limine boots the same image and
the check fails); `LEATOS_BOOT=uefi scripts/upgrade-test.sh` (both upgrades from a UEFI-booted
kernel, reboot → OVMF → `leatos-efi` again); the store on the boot disk (AHCI after OVMF's own
driver) opens by `store_id=`; `LEATOS_BOOT=uefi scripts/lab-test.sh` (the default lab, 55
checks; the modes that seed a store are refused: the image's own store would win);
`QEMU_PROXMOX=1` + `LEATOS_BOOT=uefi` smoke (Proxmox's q35 layout with `bios: ovmf`: the NIC
behind its bridges, the store on `sata0`); the GOP framebuffer with `-device VGA` (1280x800,
handed over as tag 8, the kernel's screen console 182x50 on it; checked by eye on 2026-11-30 in a
QEMU window, `-device VGA -display cocoa`: the boot log and the CLI, typed into from the PS/2
keyboard, render correctly, colours included). Not
run under OVMF: persist- and store-test (they boot the ELF directly; the persistent-upgrade
loader and `kexec` are covered by the UEFI upgrade test and the store by the boot disk).

The persistent upgrade keeps working unchanged: `leatos-efi` starts the boot partition's kernel
(the golden one), which enters the stored kernel through `kexec` with the boot facts it was given.

### 3.1 Disk images and the installer

- UEFI boots FAT partitions on MBR disks too (removable path `\EFI\BOOT\BOOTX64.EFI`,
  `BOOTAA64.EFI`), so the image layout stays MBR + FAT + store partition (type 0xda):
  `config-store` needs no GPT lookup. The FAT partition gets type 0xef where it is the ESP;
  BIOS images keep their layout.
- `scripts/build-image.sh --uefi` (done): Limine BIOS and `leatos-efi` (`\EFI\BOOT\BOOTX64.EFI`,
  `\boot\cmdline`) on the same partition, MBR type 0x0c kept (OVMF boots it), so one image
  boots either way.
- The installer ISO (done, step 6): `build-image.sh --iso --uefi` builds a FAT image
  `boot/efi.img` (OVMF reads FAT, not ISO 9660) with `\EFI\BOOT\BOOTX64.EFI`, the kernel,
  `\boot\cmdline` = `install=1 …` and the install image as `\boot\module`, registered by
  xorriso as the El Torito EFI entry and as a partition (`--efi-boot boot/efi.img
  -efi-boot-part --efi-boot-image`, Limine's recipe), next to Limine's BIOS entry; the kernel and
  the install image are on the ISO twice (92 MiB). The image it installs is built with
  `--uefi`. `LEATOS_BOOT=uefi scripts/install-test.sh`: every case under OVMF (the CD, the
  installed disk through its own `leatos-efi`, the ISO as a USB stick through the EFI
  partition); its `corrupt` control now flips every copy of the install image (headers on a
  512-byte boundary; the kernels hold the magic as a constant).

### 3.2 aarch64 (step 5)

Done:

- `leatos-efi` builds for `aarch64-unknown-uefi` too (`cargo kbuild-efi-a64`, `kclippy-efi-a64`;
  `BOOTAA64.EFI`); `build-image.sh --arch aarch64` writes a UEFI-only image (no Limine);
  `qemu-run.sh` boots it with `LEATOS_ARCH=aarch64 QEMU_FIRMWARE=uefi` (QEMU virt, AAVMF =
  `edk2-aarch64-code.fd` + its variable store, `acpi=off`: with ACPI the firmware installs no
  device tree). The stub reads the DTB from the configuration table (its GUID), places the
  kernel like on x86_64, exits boot services, cleans the kernel, the DTB and the boot
  information to the point of coherency, turns the MMU and the caches off at the current EL and
  enters with x0 = DTB, x1 = Multiboot2 info, x2 = magic (§1.4).
- The kernel takes Multiboot2 info on aarch64 (`platform::multiboot2` is shared now): command
  line, RAM region (the available one holding the kernel, from the firmware's map, not the DTB's
  `/memory`) and module; the DTB still describes the devices and stays `BootInfo::keep`.
  `boot.S` maps the info's GiB as normal memory.
- **PCI**: AAVMF puts 64-bit BARs in QEMU virt's high window at 512 GiB, beyond the kernel's
  39-bit address space; such BARs move to the top of the 32-bit window (`pci::assign_bars`,
  logged; firmware fills the window from the bottom).
- **`kexec` on aarch64** (`arch/aarch64/kexec.rs` + `kexec.S`): the boot information (the new
  command line, the saved map) and the trampoline in scratch; the source and scratch cleaned to
  the point of coherency; MMU and caches off; the trampoline cleans and invalidates the
  destination (by address, which needs the MMU off for the old kernel's unmapped guard pages),
  copies (16-byte pairs, then the tail by bytes: exactly the image; with the MMU off every
  access is Device memory, so source and destination must be aligned, which `exec` asserts),
  invalidates it again and enters the kernel with the kept DTB. The I-cache is
  invalidated for every core (`ic ialluis`, Inner Shareable; also in `boot.S` and `leatos-efi`):
  the new text may sit where the old one was, and a core whose CPU_OFF kept its caches (HVF's
  does not even stop) must not run stale lines; each secondary also invalidates its own I-cache
  (`ic iallu`) before its MMU goes on. The other cores power
  off first (`park` calls PSCI CPU_OFF once `smp::park_others` asks, which waits for
  AFFINITY_INFO to report each off). `upgrade.rs` asks for no Multiboot2 header on aarch64.
- Found on the way, each with its check:
  - `boot.S` assumed SPSel=1 at entry; a kernel entered by `kexec` comes from EL1t (SPSel=0),
    so SP_EL1 stayed at the old kernel's exception stack: harmless at the same address, the
    first interrupt faulted after a `kexec` elsewhere. Now `msr spsel, #1` explicitly.
  - `boot.S` let only MPIDR affinity 0 boot; `kexec` runs in the services task, on core 2 with
    4 cores. Whichever core enters boots now (its MPIDR is read at run time); spin-table
    firmware that releases every core at the entry is not supported.
  - A core stopped from its stop IPI's handler left that SGI active in its redistributor (CPU_ON
    resets the CPU interface, not the redistributor), so the new kernel's wake IPIs never
    reached it: GIC init now clears the active state (`ICACTIVER`) of SGIs / PPIs and SPIs.
  - QEMU's HVF backend (11.1.3, unchanged on master 2026-11-29): after a `kexec` under HVF only
    the boot core runs. TCG is right; real PSCI firmware never returns from CPU_OFF. Not
    worked around. Cause, from the source:
    - CPU_ON: `arm_set_cpu_on_async_work` (target/arm/arm-powerctl.c) resets the CPU and sets
      PC / x0 in `env` but never marks the vCPU's state dirty, so `hvf_arch_vcpu_exec`'s
      `flush_cpu_state` does not write it to Hypervisor.framework: the vCPU resumes with its
      old registers (PC, MMU) instead of at the entry. A first boot works only because
      `hvf_init_vcpu` leaves a new vCPU dirty. Fix: `cpu_synchronize_state()` at the start of
      the async work (any accelerator: the changes are then flushed).
    - CPU_OFF: `hvf_handle_psci_call` only queues `arm_set_cpu_off`'s work and leaves the exit
      code 0, so the run loop re-enters the guest after the `hvc` (x0 = 0) until a kick runs the
      work; CPU_SUSPEND sets `EXCP_HLT` instead, which CPU_OFF (and SYSTEM_OFF / RESET) should
      too.
- Tests: `LEATOS_BOOT=uefi LEATOS_ARCH=aarch64` smoke (every case, `efi_base=random`) and
  upgrade-test (512 MiB: AAVMF leaves the DTB mid-RAM, the region after it must hold the
  staging area); `LEATOS_ARCH=aarch64 scripts/upgrade-test.sh` (HVF, TCG, `QEMU_SMP=4`): two
  in-RAM upgrades, the second to a random address; with more than one core every upgraded kernel
  must bring up as many cores as the first (TCG; skipped under HVF), control: no CPU_OFF fails
  it. The "booted with gen=N and got DHCP" check looks at the last boot only (a watchdog reset
  into a fresh boot used to satisfy it).

## 4. Real aarch64 hardware: what else it needs

Position independence, UEFI and `kexec` are done (steps 1–5); still open per board (no board
chosen yet):

- **Interrupt controller**: GICv2 as well as GICv3 (`arch/aarch64/irqchip.rs` is v3 only).
- **PSCI conduit**: SMC as well as HVC, from the DTB's `/psci` `method` (read already; SMC
  untested).
- **Console**: the UART from `/chosen/stdout-path` (PL011, or 8250 / ns16550 on many SoCs).
- **Early map granularity**: 1 GiB blocks (`boot.S`, `boot_map_ram`) are too coarse where a SoC
  puts MMIO in a GiB with RAM: 2 MiB blocks there.
- **Address space**: 39-bit VA; RAM, the DTB or the boot information above 4 GiB (the loader
  keeps them below) or devices above 512 GiB need more.
- **Timer**: the generic timer stays; the hybrid-idle spin window is 0 on hardware already.
- **NIC drivers** for the board's Ethernet: the biggest item, per board.
- **Reserved memory** in the DTB (`/reserved-memory`, TF-A's region) is not honoured without
  UEFI (with `leatos-efi` the firmware's map leaves it out).
- Not planned: ACPI-only aarch64 machines (servers); DTB is the description we parse.

## 5. Steps

| Step | Est. | Done when |
|---|---|---|
| 1. x86_64 PIE: link, linker script with RELRO, `boot.S` self-relocation, AP trampoline fields | 4–6 days | every current x86_64 test passes with the PIE kernel at 1 MiB (smoke, lab, upgrade, persist, install, `LEATOS_BOOT=limine`); RELRO selftest + its fault control |
| 2. `boot-image` `ET_DYN` + base, `kexec_base=` | 3–4 days | `upgrade-test.sh` with `kexec_base=random` boots the new kernel elsewhere; control: a `reloc-off` feature build crashes there and the test fails |
| 3. aarch64 PIE: `adrp`, relocation pass + cache clean, early map from the kernel's GiB, Image header | 1 wk | smoke + lab under HVF and TCG; the flat Image boots with QEMU `-kernel` at another RAM base (`-m` / `virt` memory map) |
| 4. `leatos-efi` x86_64 + `build-image.sh --uefi` | 1.5–2 wk | smoke, lab and store tests under OVMF (`QEMU_FIRMWARE=uefi`, `edk2-x86_64-code.fd` from Homebrew's QEMU) with `efi_base=random`; persist-test under OVMF; Proxmox `QEMU_PROXMOX=1` with OVMF |
| 5. `leatos-efi` aarch64 + aarch64 `kexec` | 1.5 wk | smoke + lab under AAVMF (`edk2-aarch64-code.fd`) with `efi_base=random`; upgrade-test on aarch64 |
| 6. Installer ISO with EFI boot | 3–5 days | `install-test.sh` under OVMF |
| 7. First aarch64 board (the CM4, without UEFI) | per board | §4 for that board; its NIC driver is a milestone of its own |

Steps 1–3 change nothing for the apu4 except the kernel's ELF type and boot code; each is
checked on it with `upload.sh --persist` (the trial and its rollback keep it safe).

Every new check gets its negative control (CLAUDE.md): a kernel that skips the relocation pass
must fail the off-base boots, and the RELRO check must fault when the region is writable.

## 6. Risks and open questions

- **`ET_DYN` acceptance.** QEMU's PVH loader, Limine's Multiboot2 loader (step 1) and QEMU's
  aarch64 ELF loader (step 3) take it. Older LeatOS kernels' `boot_image::parse`
  refuses `ET_DYN`, and **the apu4's loader is the kernel on its boot partition** (replaced only
  by reflashing, which also wipes the store): it would erase a stored PIE trial as rejected and
  roll back (safe, but the PIE kernel never stays). Two ways onto the apu4: reflash with
  `build-image.sh --config` (store and leases are lost), or patch `e_type` to `ET_EXEC` after
  linking (loaders read program headers only; the kernel relocates itself regardless), then
  `boot_image` tells a PIE by its `PT_DYNAMIC` instead. Decided (2026-11-30): the apu4 gets
  the PIE kernel by reflashing / the mSATA install (M16 step 5, after the soak run), which puts
  a PIE loader on its boot partition; no `e_type` patch.
- **Limine's relocatable Multiboot2 tag** is not needed (it loads at the link address), so it is
  not checked.
- **Firmware RAM at the link address under OVMF**: irrelevant once `leatos-efi` chooses the
  base, but the old kernel's `kexec` target (link address) may then be firmware-reserved:
  `upgrade::prepare` must check the target against the memory map it was given
  (`kexec::is_free_ram` exists) and pick a free base otherwise (done: `upgrade::choose_base`, §3).
- **Secure Boot**: out of scope; `leatos-efi` is unsigned (Proxmox OVMF without the
  pre-enrolled keys, boards with Secure Boot off).
- **Which aarch64 board** (first: the CM4, neither of the two below) decides GIC version,
  UART, NIC driver and whether it has UEFI (EDK2, U-Boot's UEFI) or only U-Boot
  `booti`; both are covered by the Image header.
