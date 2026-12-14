// A small, stripped program for static analysis only. Both linkers put
// .text at 0x100001000 and .data at 0x10000c000. The labels below double
// as fixed expectations for the GUI's caller, store and type checks.
.text
.globl entry
entry:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str x19, [sp, #16]
    bl global_reader
    mov x19, x0
    bl sorter
    add x19, x19, x0
    cbz x19, finish
    bl first
    bl second
    bl third
    bl fourth
    bl fifth
    mov x1, x0
    mov x0, x19
    bl callee
    mov x0, x19
    bl reader
finish:
    mov x0, x19
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #32
    ret

.org 0x100
first:
    add x0, x0, #3
    eor x0, x0, x0, lsr #3
    ret
.org 0x140
second:
    add x0, x0, #5
    lsl x0, x0, #3
    .if revised
    sub x0, x0, #31
    .else
    add x0, x0, #11
    .endif
    ret
.org 0x180
third:
    cmp x0, #4
    b.hi positive
    add x0, x0, #17
    ret
positive:
    sub x0, x0, #7
    ret
.org 0x1c0
fourth:
    add x0, x0, x0, lsl #1
    add x0, x0, #13
    ret
.org 0x200
fifth:
    and x0, x0, #255
    cmp x0, #12
    b.lo small
    .if revised
    sub x0, x0, #19
    .else
    add x0, x0, #23
    .endif
small:
    lsl x0, x0, #2
    ret

.org 0x400
sorter:
    adrp x8, flag
    ldr w0, [x8, :lo12:flag]
    ret

.org 0x6e0
global_reader:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    adrp x8, pointer
    ldr x0, [x8, :lo12:pointer]
    bl report
    ldp x29, x30, [sp], #16
    ret

.org 0x1404
callee:
    sub sp, sp, #32
    .rept 14
    nop
    .endr
    str x1, [sp, #8]
    .rept 11
    nop
    .endr
    ldr x8, [sp, #8]
    add x0, x0, x8
    add sp, sp, #32
    ret

.org 0x30f4
report:
    str xzr, [x0, #8]
    ret

.org 0x31d0
reader:
    tst x0, #7
    b.ne unaligned
    mov x8, #1
    str x8, [x0, #0x18]
    ldr w9, [x0, #0x38]
    str w9, [x0, #4]
unaligned:
    ret

// Keep the PE data addresses aligned with the ELF and macOS samples.
.org 0xb000
.data
.org 0x2c
flag:
    .word 1
.org 0xd8
pointer:
    .quad 0
    .asciz "GUI live fixture"
