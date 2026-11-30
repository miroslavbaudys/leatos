# UEFI boot and a position-independent kernel (plan)

Status (2026-11-30): planned, nothing implemented. Roadmap M18.

leatos is linked and loaded at one fixed physical address: x86_64 at 1 MiB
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
ties leatos more tightly to one loader.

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
  written once by the relocation pass, then must be read-only: a new `__relro_start` /
  `__relro_end` region between `.rodata` and `.data`, mapped read-only, execute-never by
  `mm::mmu::init` (the boot page tables keep it writable until then). A selftest checks that a
  vtable address lies inside it and the region is not writable (`fault-wx` style negative
  control: a feature that writes there must fault).
- The kernel ELF becomes `ET_DYN` (§6: does every loader accept that?).

### 2.2 x86_64 `boot.S`

- `_start32` (32-bit, paging off) finds its own base: `call 1f; 1: pop %ebx` minus the
  link-time offset of `1b` from `__kernel_start` (an assembler difference, no relocation).
- BSS clear, the boot page tables (`__boot_pml4`, `__boot_pdpt`, `__boot_pd`), `lgdt` and the
  far jump to `_start64` take their addresses from that base. The far jump becomes `lret` with
  the computed target; `gdt_ptr`'s base is written at run time before `lgdt` (its `.quad gdt`
  is a data relocation, applied only later in 64-bit mode).
- In `_start64`: `lea __stack_top(%rip), %rsp`, then the relocation pass (`R_X86_64_RELATIVE`
  only: anything else stops the boot with a message on COM1), then `kernel_main`.
- The PVH note's `.long _start32` stays an absolute physical address: PVH (QEMU `-kernel`)
  loads at the link address anyway. It becomes an assembler constant (link base + offset), not
  a relocation.
- AP trampoline at 0x8000 (`arch/x86_64/smp.rs` copies it): `__boot_pml4`, `gdt_ptr` and
  `ap_start64` become fields of the trampoline that `smp.rs` fills in after the copy, like it
  already does with `ap_boot`.
- `kexec.S` is already position-independent (copied to scratch, RIP-relative).

### 2.3 aarch64 `boot.S`

- `ldr xN, =sym` (literal pool, absolute) → `adrp` + `add :lo12:` for stacks, BSS,
  `__l1_table`, `exception_vectors`, `secondary_ttbr`, `secondary_stacks`.
- The relocation pass (`R_AARCH64_RELATIVE`) runs before the MMU is turned on, then the image
  is cleaned to the point of coherency for the data side, with the instruction cache
  invalidated: real cores (unlike QEMU) can see stale lines otherwise.
- The early identity map stops assuming RAM = 1–4 GiB: the 1 GiB block containing the kernel
  is mapped normal memory, everything else device; `mm::mmu::init` builds the real map from
  the DTB's RAM as today.
- An **arm64 Image header** at the start of `.text.boot` (`code0`/`code1` branch,
  `text_offset`, `image_size`, flags = 4 KiB pages, anywhere in RAM, magic `ARM\x64`): QEMU
  `-kernel`, U-Boot `booti` and UEFI loaders all understand it, so one flat binary covers QEMU
  and boards. `scripts/qemu-run.sh` keeps booting the ELF; the flat Image is an extra
  `objcopy` output.
- `BootInfo.ram`, the DTB placement assumption in `linker.ld` (DTB at the start of RAM) and the
  `0x4000_0000` constants in comments and checks become what the DTB says.

### 2.4 `boot-image` and `kexec`

- `boot_image::parse` accepts `ET_DYN` with a chosen base: segments are placed at
  `base + (paddr - link base)`, the entry likewise; base aligned to 2 MiB; the whole image
  checked against the allowed range as today. Host tests and the `boot_image` fuzz target
  cover both types.
- `upgrade::prepare` picks the base. Default: the link address (no behaviour change). With the
  new kernel elsewhere than the old one, `kexec.S`'s "source above destination" rule turns into
  "the ranges do not overlap, or source above destination".
- A boot argument `kexec_base=<addr>|random` (docs/boot-arguments.md) loads the next kernel at
  another 2 MiB-aligned free address: the lab's proof that relocation works (§5).

## 3. `leatos-efi`

New workspace member `efi/` (binary `leatos-efi`), same unsafe policy as the kernel (denied,
modules opt in with a reason, `// SAFETY:` per block). Its logic (choose a base, convert the
memory map, build the boot information) lives in `boot-image` (sans-IO, tested, fuzzed); the
stub itself only talks to the firmware and jumps. Cargo aliases `kbuild-efi`,
`kbuild-efi-a64`.

Flow:

1. Leave the firmware's 5-minute watchdog armed: it resets the machine if the stub hangs, and
   `ExitBootServices` disarms it. leatos arms its own hardware watchdog later, as today.
2. Read `\leatos\leatos` (the kernel ELF), `\leatos\cmdline` (one line, like `limine.conf`'s
   `cmdline`, including `store_id=`), optionally `\leatos\module` (the installer's image) from
   the ESP the stub was loaded from (`LoadedImage` → `SimpleFileSystem`). Load options, if
   given, are appended to the command line.
3. Collect: RSDP (config table, ACPI 2.0 GUID), DTB (config table, DTB GUID; aarch64), GOP
   framebuffer (linear, 32 bpp, like Multiboot2 tag 8).
4. Choose a base: `AllocatePages(MaxAddress)` below 4 GiB on x86_64 (the Multiboot2 entry is
   32-bit), 2 MiB aligned, size = the image's memory size. `efi_base=<addr>|random` (stub
   option, from the same command line) for tests.
5. `GetMemoryMap` + `ExitBootServices` (retried once on a stale map key, as the spec requires).
   Conventional, loader and boot-services memory become available RAM; runtime services,
   ACPI NVS, reserved, MMIO and unusable stay out. Runtime services are not used:
   `SetVirtualAddressMap` is not called and leatos keeps its own RTC and reset paths.
6. Copy the image, build the Multiboot2 info in loader memory below 4 GiB, enter (§1.4). On
   aarch64 clean the image, DTB and info to the point of coherency and turn the MMU and caches
   off first (EL2 or EL1, as the firmware left it: `boot.S` already drops from EL2).

The persistent upgrade keeps working unchanged: `leatos-efi` starts the ESP's kernel (the
golden one), which enters the stored kernel through `kexec` with the boot facts it was given.

### 3.1 Disk images and the installer

- UEFI boots FAT partitions on MBR disks too (removable path `\EFI\BOOT\BOOTX64.EFI`,
  `BOOTAA64.EFI`), so the image layout stays MBR + FAT + store partition (type 0xda):
  `config-store` needs no GPT lookup. The FAT partition gets type 0xef where it is the ESP;
  BIOS images keep their layout.
- `scripts/apu-image.sh --uefi`: Limine BIOS and `leatos-efi` on the same partition, so one
  image boots either way.
- The installer ISO gets an El Torito EFI boot image (xorriso `-e`) next to Limine's BIOS one.

## 4. Real aarch64 hardware: what else it needs

Position independence and UEFI are necessary, not sufficient. Per board, still open (no board
chosen yet):

- **Cache maintenance** at every MMU-off boundary (entry, `kexec`, secondary cores):
  `secondary_ttbr` is already cleaned for that; the image itself is new.
- **Interrupt controller**: GICv2 as well as GICv3 (`arch/aarch64/irqchip.rs` is v3 only).
- **PSCI conduit**: SMC as well as HVC, from the DTB's `/psci` `method`.
- **Console**: the UART from `/chosen/stdout-path` (PL011, or 8250 / ns16550 on many SoCs).
- **Timer**: the generic timer stays; the hybrid-idle spin window is 0 on hardware already.
- **NIC drivers** for the board's Ethernet: the biggest item, per board.
- **`kexec` on aarch64** (today a stub): MMU and caches off, clean, jump with `x0` = DTB. The
  in-RAM and persistent upgrades need it.
- Not planned: ACPI-only aarch64 machines (servers); DTB is the description we parse.

## 5. Steps

| Step | Est. | Done when |
|---|---|---|
| 1. x86_64 PIE: link, linker script with RELRO, `boot.S` self-relocation, AP trampoline fields | 4–6 days | every current x86_64 test passes with the PIE kernel at 1 MiB (smoke, lab, upgrade, persist, install, `LEATOS_BOOT=limine`); RELRO selftest + its fault control |
| 2. `boot-image` `ET_DYN` + base, `kexec_base=` | 3–4 days | `upgrade-test.sh` with `kexec_base=random` boots the new kernel elsewhere; control: a `reloc-off` feature build crashes there and the test fails |
| 3. aarch64 PIE: `adrp`, relocation pass + cache clean, early map from the kernel's GiB, Image header | 1 wk | smoke + lab under HVF and TCG; the flat Image boots with QEMU `-kernel` at another RAM base (`-m` / `virt` memory map) |
| 4. `leatos-efi` x86_64 + `apu-image.sh --uefi` | 1.5–2 wk | smoke, lab and store tests under OVMF (`QEMU_FIRMWARE=uefi`, `edk2-x86_64-code.fd` from Homebrew's QEMU) with `efi_base=random`; persist-test under OVMF; Proxmox `QEMU_PROXMOX=1` with OVMF |
| 5. `leatos-efi` aarch64 + aarch64 `kexec` | 1.5 wk | smoke + lab under AAVMF (`edk2-aarch64-code.fd`) with `efi_base=random`; upgrade-test on aarch64 |
| 6. Installer ISO with EFI boot | 3–5 days | `install-test.sh` under OVMF |
| 7. First aarch64 board | per board | §4 for that board; its NIC driver is a milestone of its own |

Steps 1–3 change nothing for the apu4 except the kernel's ELF type and boot code; each is
checked on it with `apu-upload.sh --persist` (the trial and its rollback keep it safe).

Every new check gets its negative control (CLAUDE.md): a kernel that skips the relocation pass
must fail the off-base boots, and the RELRO check must fault when the region is writable.

## 6. Risks and open questions

- **`ET_DYN` acceptance.** QEMU's PVH and aarch64 ELF loaders, Limine's Multiboot2 loader and
  older leatos kernels' `boot_image::parse` (the persist path on a router that was not
  upgraded yet: it refuses `ET_DYN`) must be checked. Fallback: patch `e_type` to `ET_EXEC`
  after linking (loaders read program headers only); `boot_image` then recognises a PIE by its
  `PT_DYNAMIC`. The first PIE upload to the apu4 must go through a kernel that accepts it, so
  step 2's parser change ships before or with step 1.
- **Limine's relocatable Multiboot2 tag** is not needed (it loads at the link address), so it is
  not checked.
- **Firmware RAM at the link address under OVMF**: irrelevant once `leatos-efi` chooses the
  base, but the old kernel's `kexec` target (link address) may then be firmware-reserved:
  `upgrade::prepare` must check the target against the memory map it was given
  (`kexec::is_free_ram` exists) and pick a free base otherwise.
- **Secure Boot**: out of scope; `leatos-efi` is unsigned (Proxmox OVMF without the
  pre-enrolled keys, boards with Secure Boot off).
- **Which aarch64 board first** decides GIC version, UART, NIC driver and whether it has UEFI
  (EDK2, U-Boot's UEFI) or only U-Boot `booti`; both are covered by the Image header.
