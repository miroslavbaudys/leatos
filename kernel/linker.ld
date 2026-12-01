/*
 * leatos kernel linker script — QEMU aarch64 `virt` machine.
 *
 * RAM starts at 0x4000_0000. For bare-metal ELF images QEMU places the
 * device tree blob at the very start of RAM and reserves up to 1 MiB for it,
 * so the kernel is linked 2 MiB in to stay clear of it.
 *
 *   0x4000_0000  DTB (placed by QEMU)
 *   0x4020_0000  .text (RX) | .rodata (R) | .data .bss .page_tables (RW)
 *                [guard] exception stack  [guard] kernel stack
 *   __kernel_end -> heap starts here (rest of RAM, size from the DTB)
 *
 * Every section boundary is page-aligned so the MMU can apply W^X
 * permissions per section (kernel/src/mm/mmu.rs). Guard pages are left
 * unmapped so stack overflows fault instead of corrupting memory.
 */
ENTRY(_start)

/* The link address. The kernel is position independent (static PIE,
 * docs/uefi-and-pie.md): boot.S relocates it when loaded elsewhere; the
 * arm64 Image header at _start lets QEMU, U-Boot (booti) and UEFI loaders
 * take the flat binary (llvm-objcopy -O binary). */
KERNEL_BASE    = 0x40200000;
STACK_SIZE     = 0x40000; /* 256 KiB kernel (thread) stack, SP_EL0 */
EXC_STACK_SIZE = 0x4000;  /* 16 KiB exception stack, SP_EL1     */
PAGE           = 4096;

SECTIONS
{
    . = KERNEL_BASE;
    __kernel_start = .;

    __text_start = .;
    .text : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }
    . = ALIGN(PAGE);
    __text_end = .;

    __rodata_start = .;
    .rodata : { *(.rodata .rodata.*) }
    /* What boot.S patches once and the table it patches from, inside the
     * read-only range: mm::mmu maps it read-only afterwards (see
     * linker-x86_64.ld). */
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

    /* Boot level-1 translation table (coarse 1 GiB identity map, boot.S). */
    . = ALIGN(PAGE);
    .page_tables (NOLOAD) : {
        __l1_table = .;
        . += PAGE;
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

    /* Link-time constants for boot.S (absolute: no relocation in a PIE). */
    __link_base = ABSOLUTE(__kernel_start);
    __image_size = ABSOLUTE(__kernel_end - __kernel_start);

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) *(.interp) }
}
