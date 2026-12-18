| Routines that hand their caller a value outside D0, for zword's 68000
| tests. Hand-written; loaded at 0x1000 with no vector table.
|
|   m68k-linux-gnu-as -m68000 -o results.o results.s
|   m68k-linux-gnu-ld -Ttext=0x1000 --oformat binary -o results.bin results.o

        .text

| 0x1000: twice D0, returned in D1 only.
double_in_d1:
        move.l  %d0,%d1
        add.l   %d1,%d1
        rts

| 0x1006: the address of entry D0 of a table of words, returned in A0.
entry_in_a0:
        lea     words(%pc),%a0
        adda.l  %d0,%a0
        adda.l  %d0,%a0
        rts

| 0x1010: whether D0.w is below 10, returned in the carry flag.
below_ten:
        cmpi.w  #10,%d0
        rts

| 0x1016: calls below_ten and branches on what it left.
caller:
        bsr.s   below_ten
        bcs.s   1f
        moveq   #0,%d0
1:      rts

| 0x101e: uses D2, D3 and A2 and restores them: only D0 is a result.
restores:
        movem.l %d2-%d3/%a2,-(%sp)
        move.l  %d0,%d2
        move.l  %d2,%d3
        add.l   %d3,%d2
        movea.l %d2,%a2
        move.l  %a2,%d0
        movem.l (%sp)+,%d2-%d3/%a2
        rts

| 0x1032: a frame, one saved register, an argument from the stack.
framed:
        link    %a6,#-4
        move.l  %d2,-(%sp)
        move.l  8(%a6),%d2
        add.l   %d2,%d2
        move.l  %d2,-4(%a6)
        move.l  -4(%a6),%d0
        move.l  (%sp)+,%d2
        unlk    %a6
        rts

| 0x104c: quotient in D0, remainder in D1 (D1.w / 10).
divide:
        andi.l  #0xffff,%d1
        divu.w  #10,%d1
        move.l  %d1,%d0
        swap    %d1
        ext.l   %d0
        rts

| 0x105e: changes D2 and does not put it back.
clobbers_d2:
        move.l  %d0,%d2
        addq.l  #1,%d2
        move.l  %d2,%d0
        rts

| 0x1066: a compare that a branch inside reads: no flag result.
branches:
        tst.l   %d0
        beq.s   1f
        moveq   #1,%d0
1:      rts

        .even
words:  .word   3, 5, 8, 13
