// memcpy and memmove with NEON registers (docs/boot-and-memory.md, "Unaligned
// accesses"). The precompiled ones of `compiler_builtins` are built with
// `strict-align`: 8 bytes a step, single bytes when source and destination are
// not aligned alike. These replace them (theirs are weak symbols). Assembly,
// because the compiler may turn a copy loop written in Rust into a call to memcpy.
//
// One routine for both: up to 128 bytes everything is loaded before anything is
// stored; longer copies run away from the overlap, forwards or backwards, and
// each 64-byte block is loaded before the stores that could reach it.
// Unaligned accesses: the MMU is on and neither side is Device memory
// (`mmio::Region` is the way there). Not for code running with the MMU off.
//
// x0 = destination (returned), x1 = source, x2 = length. Uses x3-x9, q0-q7,
// all of which a caller expects to lose.
//
// NOTE: this file goes through `global_asm!`, so it must not contain braces.

.section .text.memcpy, "ax"
.balign 64
.global memcpy
.global memmove
.type memcpy, %function
.type memmove, %function
memcpy:
memmove:
    add     x4, x1, x2              // end of the source
    add     x5, x0, x2              // end of the destination
    cmp     x2, #16
    b.lo    mem_small
    cmp     x2, #32
    b.hi    mem_33
    ldr     q0, [x1]                // 16..=32: both ends, overlapping
    ldr     q1, [x4, #-16]
    str     q0, [x0]
    str     q1, [x5, #-16]
    ret
mem_33:
    cmp     x2, #64
    b.hi    mem_65
    ldp     q0, q1, [x1]            // 33..=64
    ldp     q2, q3, [x4, #-32]
    stp     q0, q1, [x0]
    stp     q2, q3, [x5, #-32]
    ret
mem_65:
    cmp     x2, #128
    b.hi    mem_long
    ldp     q0, q1, [x1]            // 65..=128
    ldp     q2, q3, [x1, #32]
    ldp     q4, q5, [x4, #-64]
    ldp     q6, q7, [x4, #-32]
    stp     q0, q1, [x0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x5, #-64]
    stp     q6, q7, [x5, #-32]
    ret

mem_small:                          // 0..=15
    tbz     x2, #3, 1f
    ldr     x6, [x1]                // 8..=15
    ldr     x7, [x4, #-8]
    str     x6, [x0]
    str     x7, [x5, #-8]
    ret
1:  tbz     x2, #2, 2f
    ldr     w6, [x1]                // 4..=7
    ldr     w7, [x4, #-4]
    str     w6, [x0]
    str     w7, [x5, #-4]
    ret
2:  cbz     x2, 3f
    lsr     x8, x2, #1              // 1..=3: first, middle, last
    ldrb    w6, [x1]
    ldrb    w7, [x1, x8]
    ldrb    w9, [x4, #-1]
    strb    w6, [x0]
    strb    w7, [x0, x8]
    strb    w9, [x5, #-1]
3:  ret

    // More than 128 bytes. The destination starts inside the source: backwards.
mem_long:
    sub     x6, x0, x1
    cmp     x6, x2
    b.lo    mem_back
    // Forwards, the destination's blocks 16-byte aligned: x3 = destination rounded
    // down, x1 = the source moved with it, the next block to store at x3 + 16 (in
    // q2-q5 already), x2 = bytes left behind that block, minus 64.
    ldr     q0, [x1]
    and     x6, x0, #15
    bic     x3, x0, #15
    sub     x1, x1, x6
    ldp     q2, q3, [x1, #16]
    ldp     q4, q5, [x1, #48]
    str     q0, [x0]
    add     x2, x2, x6
    subs    x2, x2, #144
    b.ls    2f
1:  stp     q2, q3, [x3, #16]
    ldp     q2, q3, [x1, #80]
    stp     q4, q5, [x3, #48]
    ldp     q4, q5, [x1, #112]
    add     x1, x1, #64
    add     x3, x3, #64
    subs    x2, x2, #64
    b.hi    1b
2:  ldp     q0, q1, [x4, #-64]      // the last 64 bytes, before the block's stores
    ldp     q6, q7, [x4, #-32]
    stp     q2, q3, [x3, #16]
    stp     q4, q5, [x3, #48]
    stp     q0, q1, [x5, #-64]
    stp     q6, q7, [x5, #-32]
    ret

    // Backwards, the same from the end: x3 = the destination's end rounded down,
    // x4 = the source's moved with it, the next block to store below x3.
mem_back:
    cbz     x6, 3f                  // onto itself
    ldr     q0, [x4, #-16]
    and     x6, x5, #15
    bic     x3, x5, #15
    sub     x4, x4, x6
    ldp     q2, q3, [x4, #-32]
    ldp     q4, q5, [x4, #-64]
    str     q0, [x5, #-16]
    sub     x2, x2, x6
    subs    x2, x2, #128
    b.ls    2f
1:  stp     q2, q3, [x3, #-32]
    ldp     q2, q3, [x4, #-96]
    stp     q4, q5, [x3, #-64]
    ldp     q4, q5, [x4, #-128]
    sub     x4, x4, #64
    sub     x3, x3, #64
    subs    x2, x2, #64
    b.hi    1b
2:  ldp     q0, q1, [x1]            // the first 64 bytes, before the block's stores
    ldp     q6, q7, [x1, #32]
    stp     q2, q3, [x3, #-32]
    stp     q4, q5, [x3, #-64]
    stp     q0, q1, [x0]
    stp     q6, q7, [x0, #32]
3:  ret
.size memcpy, . - memcpy
.size memmove, . - memmove
