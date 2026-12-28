/*
 * leatos x86_64 entry: PVH (QEMU `-kernel`) or Multiboot2 (Limine on the
 * apu4, booted by SeaBIOS from USB/SD).
 *
 * PVH loaders find the 32-bit entry point in the XEN_ELFNOTE_PHYS32_ENTRY
 * note below; Multiboot2 loaders find the header in .multiboot2 (first
 * 32 KiB of the file) and use the ELF entry, the same _start32. Both enter
 * in 32-bit protected mode, paging off, with %ebx = physical address of
 * the boot information (PVH hvm_start_info / Multiboot2 info); Multiboot2
 * also sets %eax = 0x36d76289, which kernel_main gets as its second argument.
 *
 * The kernel is position independent (docs/uefi-and-pie.md): linked at
 * 1 MiB, it runs wherever the loader put it (2 MiB aligned, below 4 GiB).
 * Nothing here uses an absolute address; the 64-bit part applies the
 * kernel's R_X86_64_RELATIVE relocations before any Rust code runs (also
 * at the link address: the linker leaves the patched words zero).
 *
 * This stub:
 *   0. finds its load address (call/pop),
 *   1. zeroes .bss and the boot page tables,
 *   2. identity-maps the low 4 GiB with 2 MiB pages (RAM, ACPI tables,
 *      PCIe ECAM, LAPIC/IOAPIC; replaced by mm::mmu with W^X 4 KiB pages),
 *   3. enables PAE, long mode, NX (EFER.NXE) and CR0.WP (supervisor writes
 *      honour read-only pages: the W^X guarantee),
 *   4. loads a 64-bit GDT, jumps to 64-bit code, sets up the kernel stack,
 *   5. relocates the kernel and calls kernel_main(start_info) in Rust.
 */

    .pushsection .note.Xen, "a", @note
    .balign 4
    .long 4                 /* name size ("Xen\0") */
    .long 4                 /* descriptor size */
    .long 18                /* XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .balign 4
    .long __pvh_entry       /* linker script: absolute, PVH loads at the link address */
    .balign 4
    .popsection

    /* Multiboot2 header: magic, architecture 0 (i386), length, checksum,
     * a framebuffer request, the end tag (the ELF headers say where to
     * load). The framebuffer tag (5) is optional (flags bit 0): width and
     * height 0 = the loader's choice (Limine: the display's preferred mode,
     * QEMU / Proxmox `vga: std` 1280x800), 32 bits per pixel; without
     * video (the apu4) the loader boots without one. drivers::screen draws
     * the console there (boot information tag 8). */
    .section .multiboot2, "a"
    .balign 8
mb2_header:
    .long   0xe85250d6
    .long   0
    .long   mb2_header_end - mb2_header
    .long   0x100000000 - (0xe85250d6 + (mb2_header_end - mb2_header))
    .word   5, 1            /* framebuffer, optional */
    .long   20
    .long   0, 0, 32        /* width, height, depth */
    .long   0               /* pad to 8 */
    .word   0, 0
    .long   8
mb2_header_end:

    .section .text.boot, "ax"
    .code32
    .global _start32
_start32:
    cli
    cld
    mov     %ebx, %ebp                  /* keep the boot-info pointer */
    mov     %eax, %esi                  /* and the Multiboot2 magic */

    /* Where are we? call/pop needs a stack and the loader gives none:
     * borrow bytes 4..8 of the boot information (Multiboot2: reserved;
     * PVH: version) and put them back. */
    mov     4(%ebp), %edx
    lea     8(%ebp), %esp
    call    .Lhere
.Lhere:
    pop     %ebx                        /* %ebx = run-time address of .Lhere */
    mov     %edx, 4(%ebp)
    lea     (__stack_top - .Lhere)(%ebx), %esp

    /* zero .bss */
    lea     (__bss_start - .Lhere)(%ebx), %edi
    lea     (__bss_end - .Lhere)(%ebx), %ecx
    sub     %edi, %ecx
    shr     $2, %ecx
    xor     %eax, %eax
    rep stosl

    /* zero the boot page tables (PML4, PDPT, 4 x PD = 6 pages) */
    lea     (__boot_pml4 - .Lhere)(%ebx), %edi
    mov     $(6 * 1024), %ecx
    rep stosl

    /* PML4[0] -> PDPT */
    lea     (__boot_pdpt - .Lhere)(%ebx), %eax
    or      $0x3, %eax                  /* present | writable */
    mov     %eax, (__boot_pml4 - .Lhere)(%ebx)

    /* PDPT[0..4] -> PD0..PD3 */
    lea     (__boot_pd - .Lhere)(%ebx), %eax
    or      $0x3, %eax
    lea     (__boot_pdpt - .Lhere)(%ebx), %edi
    mov     $4, %ecx
1:  mov     %eax, (%edi)
    add     $4096, %eax
    add     $8, %edi
    loop    1b

    /* PD0..PD3: 2048 x 2 MiB pages = 0..4 GiB, present | writable | PS */
    lea     (__boot_pd - .Lhere)(%ebx), %edi
    mov     $0x83, %eax
    mov     $2048, %ecx
2:  mov     %eax, (%edi)
    add     $0x200000, %eax
    add     $8, %edi
    loop    2b

    /* CR4.PAE. Of the loader's other bits only MCE stays (without it a
     * machine check shuts the CPU down unreported): LA57 (UEFI on CPUs with
     * 5-level paging) would read the 4-level tables below wrongly, and it
     * can change only here, outside long mode. */
    mov     %cr4, %eax
    and     $(1 << 6), %eax
    or      $(1 << 5), %eax
    mov     %eax, %cr4
    lea     (__boot_pml4 - .Lhere)(%ebx), %eax
    mov     %eax, %cr3

    /* EFER.LME | EFER.NXE */
    mov     $0xc0000080, %ecx
    rdmsr
    or      $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* CR0.PG | CR0.WP | CR0.PE: long mode active; CD | NW off: caches on */
    mov     %cr0, %eax
    and     $0x9fffffff, %eax
    or      $0x80010001, %eax
    mov     %eax, %cr0

    /* gdt_ptr's base is a 64-bit relocation, applied only in _start64:
     * write it here (the GDT is below 4 GiB). */
    lea     (gdt - .Lhere)(%ebx), %eax
    mov     %eax, (gdt_ptr + 2 - .Lhere)(%ebx)
    movl    $0, (gdt_ptr + 6 - .Lhere)(%ebx)
    lgdt    (gdt_ptr - .Lhere)(%ebx)
    lea     (_start64 - .Lhere)(%ebx), %eax
    pushl   $0x08                       /* far return into the 64-bit code segment */
    pushl   %eax
    lret

    .code64
_start64:
    mov     $0x10, %ax
    mov     %ax, %ds
    mov     %ax, %es
    mov     %ax, %ss
    xor     %eax, %eax
    mov     %ax, %fs
    mov     %ax, %gs
    lea     __stack_top(%rip), %rsp

    /* Relocate: every entry of .rela.dyn must be R_X86_64_RELATIVE (a
     * static PIE has no others): *(offset + delta) = addend + delta, with
     * delta = where we run - where we were linked. */
    lea     __kernel_start(%rip), %rdx
    movabs  $__link_base, %rax
    sub     %rax, %rdx
    mov     %rdx, kernel_load_offset(%rip) /* arch::load_offset() */
    lea     __rela_start(%rip), %rcx
    lea     __rela_end(%rip), %r8
.Lreloc:
    cmp     %r8, %rcx
    jae     .Lreloc_done
    cmpl    $8, 8(%rcx)                 /* ELF64_R_TYPE(r_info) == R_X86_64_RELATIVE */
    jne     .Lreloc_bad
    mov     (%rcx), %rax
    add     %rdx, %rax
    mov     16(%rcx), %r9
    add     %rdx, %r9
    mov     %r9, (%rax)
    add     $24, %rcx
    jmp     .Lreloc
.Lreloc_bad:
    /* No console yet: "R?" on COM1 (QEMU prints it unconfigured), halt. */
    mov     $0x3f8, %dx
    mov     $'R', %al
    out     %al, %dx
    mov     $'?', %al
    out     %al, %dx
5:  cli
    hlt
    jmp     5b
.Lreloc_done:

    mov     %ebp, %edi                  /* arg 0: boot info (zero-extended) */
    mov     %esi, %esi                  /* arg 1: magic (clear the upper half) */
    xor     %ebp, %ebp
    call    kernel_main
3:  cli
    hlt
    jmp     3b

/*
 * Secondary cores (smp.rs): the real-mode trampoline below is copied to
 * AP_TRAMPOLINE (< 1 MiB) and started by INIT-SIPI-SIPI. It enters long
 * mode on the boot page tables (identity 0..4 GiB, executable), then jumps
 * here: switch to the kernel's final tables, take this core's stack and
 * call ap_rust(core). ap_boot = [cr3, stack top, core], written by the boot
 * core before each start. The trampoline holds no kernel addresses of its
 * own (the kernel may run anywhere): smp.rs fills in ap_tramp_cr3,
 * ap_tramp_gdt and ap_tramp_entry after copying it.
 */
    .section .text
    .code64
    .global ap_start64
ap_start64:
    mov     $0x10, %ax
    mov     %ax, %ds
    mov     %ax, %es
    mov     %ax, %ss
    xor     %eax, %eax
    mov     %ax, %fs
    mov     %ax, %gs
    mov     ap_boot(%rip), %rax
    mov     %rax, %cr3
    mov     ap_boot+8(%rip), %rsp
    mov     ap_boot+16(%rip), %rdi
    xor     %ebp, %ebp
    call    ap_rust
4:  cli
    hlt
    jmp     4b

    .set    AP_TRAMPOLINE, 0x8000
    .section .rodata.ap_trampoline, "a"
    .global ap_trampoline_start, ap_trampoline_end
    .code16
ap_trampoline_start:
    cli
    cld
    xor     %ax, %ax
    mov     %ax, %ds
    lgdtl   AP_TRAMPOLINE + (ap_gdt_ptr - ap_trampoline_start)
    mov     %cr0, %eax
    or      $1, %eax                    /* PE */
    mov     %eax, %cr0
    ljmpl   $0x08, $(AP_TRAMPOLINE + (ap_pm32 - ap_trampoline_start))
    .code32
ap_pm32:
    mov     $0x10, %ax
    mov     %ax, %ds
    mov     %ax, %es
    mov     %ax, %ss
    mov     %cr4, %eax
    or      $(1 << 5), %eax             /* PAE */
    mov     %eax, %cr4
    mov     AP_TRAMPOLINE + (ap_tramp_cr3 - ap_trampoline_start), %eax
    mov     %eax, %cr3
    mov     $0xc0000080, %ecx           /* EFER.LME | EFER.NXE */
    rdmsr
    or      $((1 << 8) | (1 << 11)), %eax
    wrmsr
    mov     %cr0, %eax
    and     $0x9fffffff, %eax           /* CD | NW off: INIT keeps them as they were */
    or      $0x80010001, %eax           /* PG | WP | PE */
    mov     %eax, %cr0
    lgdt    AP_TRAMPOLINE + (ap_tramp_gdt - ap_trampoline_start)
    ljmpl   *(AP_TRAMPOLINE + (ap_tramp_entry - ap_trampoline_start))
    .balign 8
ap_gdt:
    .quad 0
    .quad 0x00cf9a000000ffff            /* 32-bit code */
    .quad 0x00cf92000000ffff            /* data */
ap_gdt_ptr:
    .word 23
    .long AP_TRAMPOLINE + (ap_gdt - ap_trampoline_start)
    .balign 4
    .global ap_tramp_cr3, ap_tramp_gdt, ap_tramp_entry
ap_tramp_cr3:                           /* the boot PML4 */
    .long 0
ap_tramp_gdt:                           /* the kernel's GDT: limit, base */
    .word gdt_end - gdt - 1
    .long 0
    .balign 4
ap_tramp_entry:                         /* far pointer: ap_start64, code segment 0x08 */
    .long 0
    .word 0x08
ap_trampoline_end:
    .code64

/*
 * GDT: null, 64-bit code (0x08), data (0x10), and one 16-byte TSS
 * descriptor per core (0x18, 0x28, 0x38, 0x48) that exceptions.rs fills in
 * before `ltr`. Writable (.data): the CPU sets accessed/busy bits in
 * descriptors. One slot per `smp::MAX_CORES`: exceptions::init checks
 * that gdt_end - gdt_tss is exactly that (Rust indexes gdt_tss by core).
 */
    .section .data
    .balign 16
    .global gdt
gdt:
    .quad 0
    .quad 0x00af9a000000ffff            /* code: present, ring 0, long mode */
    .quad 0x00cf92000000ffff            /* data: present, ring 0, writable */
    .global gdt_tss, gdt_end
gdt_tss:
    .quad 0, 0
    .quad 0, 0
    .quad 0, 0
    .quad 0, 0
gdt_end:

    .balign 8
    .global kernel_load_offset
kernel_load_offset:                     /* written by _start64 */
    .quad 0
gdt_ptr:
    .word gdt_end - gdt - 1
    .quad gdt
