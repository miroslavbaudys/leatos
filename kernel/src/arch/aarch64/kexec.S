// In-RAM upgrade trampoline, aarch64 (kexec.rs). Position-independent
// bytes in .rodata: kexec.rs copies them into the staging area's scratch
// and jumps there with the MMU and the caches already off, because the copy
// below overwrites the running kernel.
//
// Entry: EL1, MMU and caches off, IRQs masked; the source and the scratch
// area were cleaned to the point of coherency (memory holds them). The
// destination is cleaned and invalidated here first, with the MMU off:
// by-address cache maintenance needs a translation while it is on, and the
// old kernel's guard pages have none. Afterwards no dirty line of the old
// kernel is left to be written back over the new one,
//   x0 = source (flat image), x1 = destination (both 16-byte aligned:
//   with the MMU off every access is Device memory, where a misaligned one
//   faults), x2 = length (exact), x3 = entry point, x4 = DTB, x5 = Multiboot2
//   boot information.
// Exit: like the arm64 boot protocol plus leatos's extension
// (docs/uefi-and-pie.md §1.4): x0 = DTB, x1 = boot information, x2 =
// Multiboot2 magic, x3 = 0, MMU off, entered at the kernel's entry.
//
// NOTE: this file goes through `global_asm!`, so it must not contain braces.

    .section .rodata
    .balign 16
    .global kexec_blob_start, kexec_blob_end
kexec_blob_start:
    mov     x16, x3                 // entry
    mrs     x11, ctr_el0            // D-cache line size -> x12, mask -> x13
    ubfx    x11, x11, #16, #4
    mov     x12, #4
    lsl     x12, x12, x11
    sub     x13, x12, #1
    bic     x9, x1, x13
    add     x10, x1, x2
0:  dc      civac, x9               // the old kernel's lines: written back now,
    add     x9, x9, x12             // before the copy, never after it
    cmp     x9, x10
    b.lo    0b
    dsb     sy
    mov     x9, x1
    mov     x10, x2
1:  cmp     x10, #16                // copy: aligned 16-byte pairs (x12 / x13 hold
    b.lo    4f                      // the line size and mask)
    ldp     x14, x15, [x0], #16
    stp     x14, x15, [x9], #16
    sub     x10, x10, #16
    b       1b
4:  cbz     x10, 2f                 // the tail byte by byte: exactly the image, never
    ldrb    w14, [x0], #1           // past it (bytes are always aligned)
    strb    w14, [x9], #1
    sub     x10, x10, #1
    b       4b
2:  dmb     sy                      // the copy's stores (Device memory, MMU off)
                                    // before the `dc ivac`s: nothing else orders them
    bic     x9, x1, x13             // drop any line of the destination again:
                                    // the new kernel must see memory once it
                                    // turns the caches on
    add     x10, x1, x2
3:  dc      ivac, x9
    add     x9, x9, x12
    cmp     x9, x10
    b.lo    3b
    dsb     sy
    ic      ialluis                 // every core's I-cache, not only ours: the new
    dsb     ish                     // text may sit where the old one was, and a core
    isb                             // whose CPU_OFF kept its caches must not run it
    mov     x0, x4
    mov     x1, x5
    movz    w2, #0x6289
    movk    w2, #0x36d7, lsl #16
    mov     x3, #0
    br      x16
    .balign 16
kexec_blob_end:
