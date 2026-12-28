// leatos early boot — aarch64, QEMU `virt`.
//
// Entered at _start on the boot core with the MMU off, by QEMU (ELF entry),
// the UEFI loader (`leatos-efi`) or kexec; the other cores come up later
// through PSCI CPU_ON at `_secondary_start` (below). Under HVF the core
// starts at EL1; under TCG with `virtualization=on` it may start at EL2, so
// we drop to EL1 if needed.
//
// Steps: (EL2 -> EL1) -> enable FP/SIMD -> sane SCTLR ->
//        stacks -> zero .bss -> relocate -> identity-map page tables ->
//        invalidate stale cache lines -> MMU + caches on -> exception
//        vectors -> kernel_main(dtb)
//
// Position independent (docs/uefi-and-pie.md): linked at 0x4020_0000, it
// runs wherever it was loaded. No absolute address is used here (adr_l,
// below); the relocation pass applies the kernel's R_AARCH64_RELATIVE
// entries before any Rust code runs (also at the link address: the linker
// leaves the patched words zero). Everything written with the MMU off
// (.bss, the patched data, the boot page table) is invalidated in the data
// cache before the caches go on: a loader that ran with caches on (UEFI,
// U-Boot) may have left stale lines there, which would win afterwards.
//
// NOTE: this file goes through `global_asm!`, so it must not contain braces.

// The run-time address of `sym` (PC-relative, +-4 GiB).
.macro adr_l reg, sym
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
.endm

// EL2 -> EL1, going on at `target` (as Linux's init_kernel_el). Everything EL1
// depends on is set: these registers have no reliable value here, only
// whatever the firmware left. Clobbers x1.
.macro el2_to_el1 target
    mov     x1, #(1 << 31)          // HCR_EL2.RW: EL1 is AArch64; E2H = 0, which
    msr     hcr_el2, x1             // decides the layout of the registers below
    isb
    mov     x1, #3
    msr     cnthctl_el2, x1         // EL1 may use the physical timer/counter
    msr     cntvoff_el2, xzr
    mrs     x1, mdcr_el2            // TPM, TPMCR = 0: EL1 may use the cycle
    bic     x1, x1, #(3 << 5)       // counter (cpuclock.rs)
    msr     mdcr_el2, x1
    mov     x1, #0x33ff             // RES1 bits; TFP = 0: FP/SIMD does not trap
    msr     cptr_el2, x1
    msr     hstr_el2, xzr
    mrs     x1, midr_el1            // what EL1 reads as MIDR and MPIDR (the GIC and
    msr     vpidr_el2, x1           // CPU_ON go by the latter)
    mrs     x1, mpidr_el1
    msr     vmpidr_el2, x1
    mrs     x1, id_aa64pfr0_el1
    ubfx    x1, x1, #24, #4         // GIC: system-register interface (GICv3)?
    cbz     x1, 9f
    mrs     x1, icc_sre_el2
    orr     x1, x1, #(1 << 0)       // SRE
    orr     x1, x1, #(1 << 3)       // Enable: ICC_SRE_EL1 does not trap
    msr     icc_sre_el2, x1
    isb
    mrs     x1, icc_sre_el2
    tbz     x1, #0, 9f              // SRE did not stick: no ICH_* registers
    msr     ich_hcr_el2, xzr        // no virtual interrupts
9:
    ldr     x1, =0x30d00800         // before the eret: with a stale M bit EL1's first
    msr     sctlr_el1, x1           // fetch would go through unknown page tables
    mov     x1, #0x3c5              // SPSR: EL1h, DAIF masked
    msr     spsr_el2, x1
    adr     x1, \target
    msr     elr_el2, x1
    eret
.endm

.section .text.boot, "ax"
.global _start
_start:
    // ---- arm64 Image header (Linux Documentation/arch/arm64/booting.rst) --
    // QEMU -kernel, U-Boot booti and UEFI loaders take the flat binary;
    // QEMU loads it at RAM + text_offset (raised to 2 MiB when lower), x0 =
    // DTB. As an ELF the entry is here too: the branch skips the header.
    b       primary                 // code0
    .long   0                       // code1
    .quad   0                       // text_offset (from a 2 MiB boundary)
    .quad   __image_size            // image_size: up to __kernel_end (.bss, stacks)
    .quad   0xa                     // flags: little endian, 4 KiB pages, anywhere in RAM
    .quad   0, 0, 0                 // res2..res4
    .byte   0x41, 0x52, 0x4d, 0x64  // magic "ARM\x64"
    .long   0                       // res5: no PE/COFF header
primary:
    // Whichever core enters boots: PSCI firmware (QEMU, UEFI, TF-A) starts
    // only one, and after an in-RAM upgrade that is the core that ran
    // kexec, not necessarily affinity 0 (the boot core's MPIDR is read at
    // run time: cpu::hw_core_id). Spin-table firmware that releases every
    // core here is not supported.
    mov     x19, x0                // x0 may hold the DTB address; keep it
    mov     x20, x1                 // x1, x2: Multiboot2 info + magic from leatos-efi
    mov     x21, x2                 // or kexec (docs/uefi-and-pie.md §1.4), else 0

    // ---- Drop from EL2 to EL1 if necessary --------------------------------
    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    at_el1
    el2_to_el1 at_el1

at_el1:
    // ---- FP/SIMD on (rustc emits NEON for memcpy etc.) ----------------------
    mov     x1, #(3 << 20)          // CPACR_EL1.FPEN = 0b11
    msr     cpacr_el1, x1
    // ---- Known SCTLR_EL1: RES1 bits only, MMU/caches/alignment-check off ---
    ldr     x1, =0x30d00800
    msr     sctlr_el1, x1
    isb

    // ---- Stacks --------------------------------------------------------------
    // SP_EL1 = exception stack, SP_EL0 = kernel (thread) stack. The kernel
    // runs with SPSel=0 ("EL1t"), so every exception switches to SP_EL1 and
    // a kernel stack overflow (guard page hit) can still be reported.
    // SPSel=1 explicitly: firmware enters with it set, but a kernel entered
    // by kexec comes from one running in EL1t (SPSel=0), and `mov sp` would
    // then leave SP_EL1 at the old kernel's exception stack (found with a
    // kexec to another address: the first interrupt faulted there).
    msr     spsel, #1
    adr_l   x1, __exc_stack_top
    mov     sp, x1                  // SPSel=1: writes SP_EL1
    msr     spsel, #0
    adr_l   x1, __stack_top
    mov     sp, x1                  // SPSel=0 now: writes SP_EL0

    // ---- Zero .bss (16-byte aligned by the linker script) --------------------
    adr_l   x1, __bss_start
    adr_l   x2, __bss_end
zero_bss:
    cmp     x1, x2
    b.hs    bss_done
    stp     xzr, xzr, [x1], #16
    b       zero_bss
bss_done:

    // ---- Relocate: *(offset + delta) = addend + delta ------------------------
    // delta = where we run - where we were linked (also arch::load_offset()).
    // A static PIE has only R_AARCH64_RELATIVE (1027); anything else, or
    // one that would write into .text (-z notext allows them at link time,
    // .cargo/config.toml), parks: W^X holds for code from the first boot.
    adr_l   x1, __kernel_start
    ldr     x2, =__link_base        // absolute symbol: a link-time constant
    sub     x9, x1, x2
    adr_l   x1, kernel_load_offset
    str     x9, [x1]
    adr_l   x1, __rela_start
    adr_l   x2, __rela_end
    adr_l   x6, __text_start
    adr_l   x7, __text_end
reloc:
    cmp     x1, x2
    b.hs    reloc_done
    ldp     x3, x4, [x1], #16       // r_offset, r_info
    ldr     x5, [x1], #8            // r_addend
    cmp     w4, #0x403
    b.ne    reloc_bad
    add     x3, x3, x9              // where it writes, at run time
    cmp     x3, x6
    b.lo    1f
    cmp     x3, x7
    b.lo    reloc_bad               // inside .text
1:  add     x5, x5, x9
    str     x5, [x3]
    b       reloc
reloc_bad:
    wfe                             // no console yet; never boots
    b       reloc_bad
reloc_done:

    // ---- Identity map, level-1 table, 4 KiB granule, 512 x 1 GiB blocks -----
    // Device-nGnRnE, execute-never (MMIO, PCIe ECAM, ...) except the GiB
    // that holds the kernel and the one that holds the DTB (x0): Normal WB
    // cacheable. The RAM bank's other GiBs follow after discovery
    // (mmu::boot_map_ram), the final 4 KiB map in mm::mmu.
    adr_l   x1, __l1_table
    ldr     x4, =0x0060000000000401 // device: UXN|PXN|AF|attr0|block
    ldr     x5, =0x0000000000000705 // normal: AF|inner-shareable|attr1|block
    mov     x2, #0
fill_l1:
    lsl     x3, x2, #30             // output address = index * 1 GiB
    orr     x6, x3, x4
    str     x6, [x1, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, #512
    b.lo    fill_l1
    adr_l   x3, __kernel_start
    lsr     x2, x3, #30
    lsl     x3, x2, #30
    orr     x6, x3, x5
    str     x6, [x1, x2, lsl #3]
    cbz     x19, 1f                 // no DTB in x0 (QEMU's ELF boot): GiB 0 is MMIO
    lsr     x2, x19, #30            // on virt and must stay device memory, so only a
    cmp     x2, #512                // DTB's own GiB is mapped normal
    b.hs    1f
    lsl     x3, x2, #30
    orr     x6, x3, x5
    str     x6, [x1, x2, lsl #3]
1:
    movz    w3, #0x6289             // Multiboot2 magic 0x36d76289 in x2: the info's GiB too
    movk    w3, #0x36d7, lsl #16
    cmp     w21, w3
    b.ne    2f
    lsr     x2, x20, #30
    cmp     x2, #512
    b.hs    2f
    lsl     x3, x2, #30
    orr     x6, x3, x5
    str     x6, [x1, x2, lsl #3]
2:

    // ---- Stale cache lines: invalidate what was written with the MMU off ---
    // [__rodata_start, __data_end) = patched data, .data, .bss, boot table.
    mrs     x3, ctr_el0
    ubfx    x3, x3, #16, #4         // DminLine: log2(words) of the smallest D-line
    mov     x4, #4
    lsl     x4, x4, x3              // line size in bytes
    adr_l   x2, __rodata_start
    adr_l   x3, __data_end
    sub     x5, x4, #1
    bic     x2, x2, x5
    dmb     sy                      // the stores above were to Device memory (MMU off):
                                    // only a barrier orders `dc ivac` after them
inval:
    dc      ivac, x2
    add     x2, x2, x4
    cmp     x2, x3
    b.lo    inval
    dsb     sy
    ic      ialluis                 // nor stale instructions, on any core (Inner
    dsb     ish                     // Shareable: cores the loader or an old kernel
    isb                             // left with lines for this address range)

    // MAIR: attr0 = Device-nGnRnE (0x00), attr1 = Normal WB RW-alloc (0xff),
    //       attr2 = Normal non-cacheable (0x44)
    mov     x2, #0xff00
    movk    x2, #0x44, lsl #16
    msr     mair_el1, x2
    // TCR: T0SZ=25 (39-bit VA, start at L1), WB-cacheable inner-shareable
    //      walks, TG0=4K, EPD1 (no TTBR1 walks), IPS=40-bit PA
    ldr     x2, =0x200803519
    msr     tcr_el1, x2
    msr     ttbr0_el1, x1
    dsb     ish
    isb
    tlbi    vmalle1
    dsb     ish
    isb
    mrs     x2, sctlr_el1
    orr     x2, x2, #(1 << 0)       // M: MMU on
    orr     x2, x2, #(1 << 2)       // C: data cache on
    orr     x2, x2, #(1 << 12)      // I: instruction cache on
    msr     sctlr_el1, x2
    isb

    // ---- Exception vectors ---------------------------------------------------
    adr_l   x1, exception_vectors
    msr     vbar_el1, x1
    isb

    msr     tpidr_el1, xzr          // smp::current() = 0 on the boot core
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      kernel_main             // never returns

// ---- Secondary cores ---------------------------------------------------------
// Spin-table entry (the Raspberry Pi's firmware: no PSCI): the core jumps
// here with the MMU off and no argument; its index is in spin_core, which
// the boot core wrote and cleaned to the point of coherency before the
// release (cores start one at a time).
.global _secondary_spin
_secondary_spin:
    adr_l   x0, spin_core
    ldr     x0, [x0]
    b       _secondary_start

// Entered from PSCI CPU_ON with the MMU off, x0 = core index (context ID).
// Turns on the MMU with the kernel's final tables (secondary_ttbr, cleaned
// to the point of coherency by the boot core: with the MMU off this load
// bypasses the caches), then takes this core's stacks from secondary_stacks
// (cacheable from here on), sets the vectors and calls secondary_rust.
.global _secondary_start
_secondary_start:
    mov     x19, x0
    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    2f
    el2_to_el1 2f
2:
    mov     x1, #(3 << 20)          // FP/SIMD on
    msr     cpacr_el1, x1
    ldr     x1, =0x30d00800
    msr     sctlr_el1, x1
    isb
    mov     x2, #0xff00             // MAIR and TCR as on the boot core
    movk    x2, #0x44, lsl #16
    msr     mair_el1, x2
    ldr     x2, =0x200803519
    msr     tcr_el1, x2
    adr_l   x1, secondary_ttbr
    ldr     x1, [x1]
    msr     ttbr0_el1, x1
    ic      iallu                   // this core's own I-cache: whatever CPU_ON left
    dsb     ish                     // (after a kexec it may have run the old kernel)
    isb
    tlbi    vmalle1
    dsb     ish
    isb
    mrs     x2, sctlr_el1
    orr     x2, x2, #(1 << 0)       // M
    orr     x2, x2, #(1 << 2)       // C
    orr     x2, x2, #(1 << 12)      // I
    orr     x2, x2, #(1 << 19)      // WXN, as mmu::activate sets it
    msr     sctlr_el1, x2
    isb
    adr_l   x1, secondary_stacks    // [exception stack top, kernel stack top] per core
    add     x1, x1, x19, lsl #4
    ldp     x2, x3, [x1]
    msr     spsel, #1               // as on the boot core
    mov     sp, x2                  // SPSel=1: SP_EL1 = exception stack
    msr     spsel, #0
    mov     sp, x3                  // SP_EL0 = kernel stack
    adr_l   x1, exception_vectors
    msr     vbar_el1, x1
    isb
    msr     tpidr_el1, x19
    mov     x0, x19
    bl      secondary_rust          // never returns

// ---- Exception vector table -------------------------------------------------
// 16 entries x 0x80 bytes. Order: [cur EL SP0 | cur EL SPx | lower EL A64 |
// lower EL A32] x [sync, irq, fiq, serror]. The kernel runs on SP0 (EL1t),
// so entry 1 is the normal IRQ path. Everything else is fatal for now.
.macro FATAL i
    .balign 0x80
    mov     x0, #\i
    mrs     x1, esr_el1
    mrs     x2, elr_el1
    mrs     x3, far_el1
    b       rust_exception
.endm

.section .text, "ax"
.balign 0x800
.global exception_vectors
exception_vectors:
    FATAL   0
    .balign 0x80
    b       irq_entry              // 1: IRQ, current EL, SP0 = normal kernel IRQ
    FATAL   2
    FATAL   3
    FATAL   4
    FATAL   5
    FATAL   6
    FATAL   7
    FATAL   8
    FATAL   9
    FATAL   10
    FATAL   11
    FATAL   12
    FATAL   13
    FATAL   14
    FATAL   15

// ---- IRQ entry ----------------------------------------------------------------
// Runs on SP_EL1. Saves every caller-saved register (GPRs, all SIMD q
// registers because rustc may use NEON anywhere, FPCR/FPSR, ELR/SPSR), calls
// rust_irq, and restores. Frame (720 B): x0-x18, x29, x30, ELR @0..176,
// SPSR @176, FPCR @184, FPSR @192, q0-q31 @208..720.
irq_entry:
    sub     sp, sp, #720
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x29, [sp, #144]
    mrs     x0, elr_el1
    stp     x30, x0, [sp, #160]
    mrs     x0, spsr_el1
    str     x0, [sp, #176]
    stp     q0, q1, [sp, #208]
    stp     q2, q3, [sp, #240]
    stp     q4, q5, [sp, #272]
    stp     q6, q7, [sp, #304]
    stp     q8, q9, [sp, #336]
    stp     q10, q11, [sp, #368]
    stp     q12, q13, [sp, #400]
    stp     q14, q15, [sp, #432]
    stp     q16, q17, [sp, #464]
    stp     q18, q19, [sp, #496]
    stp     q20, q21, [sp, #528]
    stp     q22, q23, [sp, #560]
    stp     q24, q25, [sp, #592]
    stp     q26, q27, [sp, #624]
    stp     q28, q29, [sp, #656]
    stp     q30, q31, [sp, #688]
    mrs     x0, fpcr
    str     x0, [sp, #184]
    mrs     x0, fpsr
    str     x0, [sp, #192]

    bl      rust_irq

    ldr     x0, [sp, #184]
    msr     fpcr, x0
    ldr     x0, [sp, #192]
    msr     fpsr, x0
    ldp     q0, q1, [sp, #208]
    ldp     q2, q3, [sp, #240]
    ldp     q4, q5, [sp, #272]
    ldp     q6, q7, [sp, #304]
    ldp     q8, q9, [sp, #336]
    ldp     q10, q11, [sp, #368]
    ldp     q12, q13, [sp, #400]
    ldp     q14, q15, [sp, #432]
    ldp     q16, q17, [sp, #464]
    ldp     q18, q19, [sp, #496]
    ldp     q20, q21, [sp, #528]
    ldp     q22, q23, [sp, #560]
    ldp     q24, q25, [sp, #592]
    ldp     q26, q27, [sp, #624]
    ldp     q28, q29, [sp, #656]
    ldp     q30, q31, [sp, #688]
    ldr     x0, [sp, #176]
    msr     spsr_el1, x0
    ldp     x30, x0, [sp, #160]
    msr     elr_el1, x0
    ldp     x18, x29, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #720
    eret

// Written once by the relocation pass (arch::load_offset()).
.section .data
.balign 8
.global kernel_load_offset
kernel_load_offset:
    .quad 0
