| A small Sega Mega Drive style ROM image, written for zword's tests.
| It is not derived from any existing ROM.
|
|   m68k-linux-gnu-as -m68000 -o rom.o rom.s
|   m68k-linux-gnu-ld -Ttext=0 --oformat binary -o rom.bin rom.o
|
| The first 0x100 bytes are the exception vector table, 0x100-0x1ff the
| console's ROM header, and code starts at 0x200.

        .text
        .org    0
vectors:
        .long   0x00fffe00              | 0: initial supervisor stack pointer
        .long   start                   | 1: reset
        .long   unhandled, unhandled    | 2-3: bus error, address error
        .long   unhandled, unhandled, unhandled, unhandled   | 4-7
        .long   unhandled, unhandled, unhandled, unhandled   | 8-11
        .fill   12, 4, 0                | 12-23: unused here
        .long   unhandled               | 24: spurious interrupt
        .long   unhandled, unhandled, unhandled   | 25-27: levels 1-3
        .long   hblank                  | 28: level 4 autovector
        .long   unhandled               | 29: level 5
        .long   vblank                  | 30: level 6 autovector
        .long   unhandled               | 31: level 7
        .long   trap0                   | 32: trap #0
        .fill   31, 4, 0                | 33-63: unused here

        .org    0x100
        .ascii  "SEGA MEGA DRIVE "                                  | console
        .ascii  "(C)ZWRD 2026.DEC"                                  | copyright
        .ascii  "ZWORD TEST IMAGE                                "  | domestic
        .ascii  "ZWORD TEST IMAGE                                "  | overseas
        .ascii  "GM 00000000-00"                                    | serial
        .word   0x1234                                              | checksum
        .ascii  "J               "                                  | devices
        .long   0, rom_end - 1                                      | ROM range
        .long   0x00ff0000, 0x00ffffff                              | RAM range
        .ascii  "            "                                      | no SRAM
        .ascii  "            "                                      | no modem
        .ascii  "                                        "          | memo
        .ascii  "JUE             "                                  | regions

        .org    0x200
        .equ    ram, 0x00ff0000
        .equ    frames, ram
        .equ    result, ram + 4
        .equ    mode, ram + 6

start:
        move.w  #0x2700, %sr            | privileged: interrupts off
        lea     ram, %a0
        move.w  #63, %d0
clear:
        clr.l   (%a0)+
        dbf     %d0, clear
        lea     table(%pc), %a0
        moveq   #table_words, %d1
        bsr.w   checksum
        move.w  %d0, result
        moveq   #3, %d0
        jsr     scale
        move.w  %d0, mode
        bsr.s   dispatch
forever:
        bra.s   forever

| d0.w = sum of d1.w words at a0
checksum:
        moveq   #0, %d0
        subq.w  #1, %d1
        bmi.s   checksum_done
checksum_loop:
        add.w   (%a0)+, %d0
        dbf     %d1, checksum_loop
checksum_done:
        rts

| d0.w = 10 * d0.w + 7, at most 999
scale:
        mulu.w  #10, %d0
        addq.w  #7, %d0
        cmpi.w  #999, %d0
        bls.s   scale_done
        move.w  #999, %d0
scale_done:
        rts

| A jump through a table of offsets: the targets are not proven.
dispatch:
        move.w  mode, %d0
        andi.w  #3, %d0
        add.w   %d0, %d0
        move.w  cases(%pc, %d0.w), %d0
        jmp     cases(%pc, %d0.w)
cases:
        .word   case0 - cases, case1 - cases, case2 - cases, case3 - cases
case0:
        clr.w   result
        rts
case1:
        addq.w  #1, result
        rts
case2:
        not.w   result
        rts
case3:
        abcd    %d1, %d0                | not modelled by the lift
        rts

vblank:
        movem.l %d0-%d1/%a0, -(%sp)
        addq.l  #1, frames
        movem.l (%sp)+, %d0-%d1/%a0
        rte

hblank:
        rte

trap0:
        addq.l  #2, 2(%sp)
        rte

unhandled:
        bra.s   unhandled

        .balign 2
table:
        .word   0x0102, 0x0304, 0x0506, 0x0708, 0xfffe
        .equ    table_words, (. - table) / 2
message:
        .asciz  "zword 68000 test image"
        .balign 2
rom_end:
