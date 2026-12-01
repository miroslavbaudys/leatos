/*
 * leatos kernel linker script — x86_64 (QEMU q35 / pc via PVH, Limine or the UEFI loader
 * via Multiboot2: Proxmox, the apu4).
 *
 * Linked at 1 MiB (physical = virtual, identity map; a loader may put the
 * position-independent kernel elsewhere, see below). Low memory below
 * 1 MiB holds firmware data (BIOS, ACPI pointers, the PVH start info) and is
 * left unmapped by mm::mmu, so null-pointer accesses fault.
 *
 *   0x0010_0000  .text (RX) | .note.Xen + .rodata (R) | .data .bss .page_tables (RW)
 *                [guard] exception stack (IST1)  [guard] kernel stack
 *   __kernel_end -> heap (rest of the RAM region, from the PVH / Multiboot2 memory map)
 *
 * Same symbol names as linker.ld (aarch64); see kernel/src/mm/sym.rs.
 */
ENTRY(_start32)

/* The link address. The kernel is position independent (static PIE,
 * docs/uefi-and-pie.md): boot.S relocates it when loaded elsewhere. */
KERNEL_BASE    = 0x100000;
STACK_SIZE     = 0x40000; /* 256 KiB kernel stack */
EXC_STACK_SIZE = 0x4000;  /* 16 KiB exception stack (TSS IST1) */
PAGE           = 4096;

SECTIONS
{
    . = KERNEL_BASE;
    __kernel_start = .;

    __text_start = .;
    .text : {
        KEEP(*(.multiboot2)) /* Multiboot2 header: must be in the first 32 KiB of the file */
        KEEP(*(.text.boot))
        *(.text .text.*)
    }
    . = ALIGN(PAGE);
    __text_end = .;

    __rodata_start = .;
    /* PVH entry note: must stay an allocated SHT_NOTE (own PT_NOTE segment). */
    .note.Xen : { KEEP(*(.note.Xen)) }
    .rodata : { *(.rodata .rodata.*) }
    /* Position-independent kernel (docs/uefi-and-pie.md §2.1): what boot.S
     * patches once (vtables, pointers in constants, the GOT) and the table
     * it patches from. Inside the read-only range, so mm::mmu maps it
     * read-only after the patching, like .rodata. */
    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }
    .got : { *(.got) }
    .got.plt : { *(.got.plt) }
    .dynamic : { *(.dynamic) }
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .gnu.hash : { *(.gnu.hash) }
    .hash : { *(.hash) }
    . = ALIGN(8);
    __rela_start = .;
    .rela.dyn : { *(.rela.dyn) }
    __rela_end = .;
    . = ALIGN(PAGE);
    __rodata_end = .;

    __data_start = .;
    .data : { *(.data .data.*) }

    . = ALIGN(16);
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    /* Boot page tables (boot.S): PML4, PDPT, 4 x PD = identity map of 0..4 GiB. */
    . = ALIGN(PAGE);
    .page_tables (NOLOAD) : {
        __boot_pml4 = .;
        . += PAGE;
        __boot_pdpt = .;
        . += PAGE;
        __boot_pd = .;
        . += 4 * PAGE;
    }
    . = ALIGN(PAGE);
    __data_end = .;

    .stacks (NOLOAD) : {
        __exc_stack_guard = .;
        . += PAGE;
        __exc_stack_bottom = .;
        . += EXC_STACK_SIZE;
        __exc_stack_top = .;

        __stack_guard = .;
        . += PAGE;
        __stack_bottom = .;
        . += STACK_SIZE;
        __stack_top = .;

        /* Secondary cores 1..3 (kernel/src/mm/stacks.rs): per core
         * [guard] exception stack [guard] kernel stack, same sizes. */
        __ap_stacks = .;
        . += 3 * (2 * PAGE + EXC_STACK_SIZE + STACK_SIZE);
        __ap_stacks_end = .;
    }

    . = ALIGN(PAGE);
    __kernel_end = .;

    /* Link-time constants for boot.S (absolute: no relocation in a PIE).
     * The PVH note needs the entry's physical address: PVH loads at the
     * link address. */
    __link_base = ABSOLUTE(__kernel_start);
    __pvh_entry = ABSOLUTE(_start32);

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) *(.interp) }
}
