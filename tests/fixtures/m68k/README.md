# 68000-family fixtures

Everything here was written for zword's tests. Nothing is derived from an
existing ROM or program, and nothing here is ever run by the tests: zword
only reads the bytes.

| File | What it is |
| --- | --- |
| `rom.s`, `rom.bin` | A 712-byte Sega Mega Drive style ROM image: exception vectors, the console's ROM header at `0x100`, and a few routines from `0x200` (a clear loop, a checksum, a jump through an offset table, interrupt handlers, one BCD instruction). The symbol addresses are in the table below. |
| `prog.c`, `prog.bin` | 219 bytes of GCC output for the 68000 (`-O1`), linked at `0x400000`, with no vector table: `.text` followed by `.rodata`. |
| `results.s`, `results.bin` | 118 bytes of hand-written routines loaded at `0x1000` that hand their caller a value outside D0 (in D1, in A0, in the carry flag), that save and restore registers, and that leave a register changed. |
| `abi.c`, `abi.bin` | 196 bytes of GCC output (`-O1 -fno-omit-frame-pointer`) linked at `0x8000`: a frame pointer, a pointer result (in A0 with a copy in D0), saved registers restored through the frame. |
| `build.sh` | Rebuilds the four images. |
| `decode.txt` | Decoder vectors: a processor (`68000` or `68020`), the bytes of one instruction, and its text at address `0x1000`. |
| `opcode-map.txt` | For each processor and each of two extension-word patterns (`0000`, `1803`): whether each of the 65,536 first words decodes when eleven copies of the pattern follow it, and to how many words, run-length encoded as `words*count` (0 words: not decoded). |
| `semantics.txt` | Results of 68000 instructions on a processor model, checked against the lifted IR by `src/m68k_ir_tests.rs`. |
| `gen_vectors.py` | Regenerates `semantics.txt`. |

## Addresses

`rom.bin` (load address 0): `start` 0x200, `checksum` 0x234, `scale` 0x242,
`dispatch` 0x254, `cases` (offset table, data) 0x268, `case0`-`case3` 0x270,
0x278, 0x280, 0x288, `vblank` 0x28c (vector 30), `hblank` 0x29c (vector 28),
`trap0` 0x29e (vector 32), `unhandled` 0x2a4 (every other used vector),
`table` (data) 0x2a6, `message` (data) 0x2b0. Initial stack pointer
0x00fffe00.

`prog.bin` (load address 0x400000): `length` 0x400000, `sum` 0x400018,
`clamp` 0x400038, `mix` 0x400054, `entry` 0x400080, `greeting` (data)
0x4000ca.

`results.bin` (load address 0x1000): `double_in_d1` 0x1000, `entry_in_a0`
0x1006, `below_ten` 0x1010, `caller` 0x1016, `restores` 0x101e, `framed`
0x1032, `divide` 0x104c, `clobbers_d2` 0x105e, `branches` 0x1066, `words`
(data) 0x106e.

`abi.bin` (load address 0x8000): `find` 0x8000, `total` 0x8030, `weigh`
0x8054, `entry` 0x8078.

## Toolchain

Ubuntu 24.04 (WSL) distribution packages: `binutils-m68k-linux-gnu` 2.42,
`gcc-m68k-linux-gnu` 13.3.0 and, for `semantics.txt` only, `qemu-user`
8.2.2.

## Decoder vectors

`decode.txt` and `opcode-map.txt` record the result of comparing zword's
decoder with `m68k-linux-gnu-objdump -D -b binary -m m68k:68000` and
`-m m68k:68020` (GNU Binutils 2.42). Every first word was followed by eight
choices of extension words (six pseudo-random families and the two fixed
patterns), 524,288 cases for each processor. Acceptance, length, mnemonic
and every operand were compared after normalising the two syntaxes.

`decode.txt` holds one case for each combination of processor, mnemonic
and operand forms on which the two agreed. `opcode-map.txt` is zword's
answer for the two fixed patterns. It differs from objdump only where the
M68000 Family Programmer's Reference Manual supports zword:

- Line-A words, and line-F words on the 68000, decode to the explicit
  instructions `linea` and `linef` (the unimplemented-instruction
  exceptions). objdump prints `.short` for line A, and decodes line F as
  68881 and 68851 coprocessor instructions even for `-m m68k:68000`.
- Line F on the 68020 (the coprocessor interface) is not decoded.
- `subq.b #n,An` (`0x5108` and the like) is rejected: byte operations on an
  address register do not exist. objdump accepts it (and rejects
  `addq.b #n,An`).
- `0x4afd` is rejected. objdump prints its own `swbeg` pseudo-instruction.
- Extension words with reserved bits set are rejected: a bit-field offset
  or width given in a register with the unused bits of the field nonzero,
  `cas2` with reserved bits, and `movec` with a control register the 68020
  does not have. objdump ignores the bits or prints the register number.

## Semantics vectors

`gen_vectors.py` assembles 3,820 cases into one static program and runs it
under `qemu-m68k` (a 68040 model). Each line is

```
cpu code d0 d1 d2 ccr seed > d0 d1 d2 ccr a0-delta a1-delta [index:long]...
```

in hexadecimal: the processor the code needs, the bytes of a snippet of one
to three instructions, the registers and condition codes before, and after
`>` the registers and condition codes after, how far A0 and A1 moved, and
the memory longs that changed. A0 starts 16 bytes into a 32-byte window
(longs 0-7), A1 at a 16-byte window (longs 8-11); long `i` starts as the
`mix(seed, i)` of the script.

qemu 8.2.2 differs from the manual for two memory shifts, so the vectors
avoid them and hand-written tests cover them: it takes the choice between
an arithmetic and a logical memory shift from opcode bit 3, which is part of
the addressing mode there (`lsr.w (a0)` shifts in the sign), and it takes V
of `asl.w <memory>` from the operand's old sign.
