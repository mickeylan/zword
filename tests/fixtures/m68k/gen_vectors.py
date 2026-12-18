#!/usr/bin/env python3
"""Make 68000 semantics vectors by running small snippets under qemu-m68k.

usage: gen_vectors.py OUT.txt
Each line:  cpu code d0 d1 d2 ccr seed > d0 d1 d2 ccr a0delta a1delta [index:long]...
(all hexadecimal).  A0 points 16 bytes into a 32-byte window (longs 0-7), A1 at
a 16-byte window (longs 8-11); long i starts as mix(seed, i); the listed longs
are the ones the snippet changed.  Snippets are position independent and run
from their first byte to their end.
"""
import random, struct, subprocess, sys

rnd = random.Random(68000)
EDGE = [0, 1, 2, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000,
        0x7fffffff, 0x80000000, 0xffffffff, 0x55555555, 0xaaaaaaaa]

def value():
    r = rnd.random()
    if r < 0.45: return rnd.choice(EDGE)
    if r < 0.6: return rnd.getrandbits(8)
    if r < 0.75: return rnd.getrandbits(16)
    return rnd.getrandbits(32)

def mix(seed, i):
    x = (seed + i * 0x9E3779B9) & 0xffffffff
    x ^= x >> 16; x = (x * 0x85EBCA6B) & 0xffffffff
    x ^= x >> 13; x = (x * 0xC2B2AE35) & 0xffffffff
    x ^= x >> 16
    return x

CC = ["t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le"]
snips = []   # (cpu, text, runs, constraint)
def S(text, runs=3, cpu="68000", small_d1=False, divide=None):
    snips.append((cpu, text, runs, small_d1, divide))

for sz in "bwl":
    for op in ["add", "sub", "cmp", "and", "or"]:
        S(f"{op}.{sz} %d1,%d0", 6)
        S(f"{op}.{sz} (%a0),%d0", 3)
        if op != "cmp":
            S(f"{op}.{sz} %d1,(%a0)", 3)
            S(f"{op}.{sz} %d1,-(%a0)", 1)
    S(f"eor.{sz} %d1,%d0", 4); S(f"eor.{sz} %d1,(%a0)+", 2)
    for op in ["addi", "subi", "cmpi", "andi", "ori", "eori"]:
        for _ in range(3):
            imm = value() & {"b": 0xff, "w": 0xffff, "l": 0xffffffff}[sz]
            S(f"{op}.{sz} #{imm},%d0", 2)
        S(f"{op}.{sz} #{value() & 0x7f},(%a0)", 1)
    for n in (1, 3, 8):
        S(f"addq.{sz} #{n},%d0", 3); S(f"subq.{sz} #{n},%d0", 3)
        S(f"addq.{sz} #{n},(%a0)", 1); S(f"subq.{sz} #{n},4(%a0)", 1)
    for op in ["addx", "subx"]:
        S(f"{op}.{sz} %d1,%d0", 8)
        S(f"{op}.{sz} -(%a1),-(%a0)", 3)
    for op in ["neg", "negx", "not", "clr", "tst"]:
        S(f"{op}.{sz} %d0", 5 if op in ("neg", "negx") else 3)
        S(f"{op}.{sz} (%a0)", 2)
    S(f"move.{sz} %d1,%d0", 3); S(f"move.{sz} (%a0)+,%d0", 2); S(f"move.{sz} %d0,-(%a0)", 2)
    S(f"move.{sz} (%a0)+,(%a1)+", 2); S(f"move.{sz} 4(%a0),-8(%a0)", 1)
    S(f"move.{sz} #{value() & 0x7f},(%a1)", 1)
    S(f"cmpm.{sz} (%a0)+,(%a1)+", 3)
    for op in ["asl", "asr", "lsl", "lsr", "rol", "ror", "roxl", "roxr"]:
        for n in range(1, 9):
            S(f"{op}.{sz} #{n},%d0", 3)
        S(f"{op}.{sz} %d1,%d0", 14, small_d1=True)
for sz in "wl":
    S(f"adda.{sz} %d1,%a1", 3); S(f"suba.{sz} %d1,%a1", 3)
    S(f"addq.{sz} #5,%a1", 1); S(f"subq.{sz} #2,%a0", 1)
    S(f"adda.{sz} (%a0),%a1", 2)
    S(f"movem.{sz} %d0-%d2,-(%a0)", 2); S(f"movem.{sz} (%a1)+,%d0-%d2", 2)
    S(f"movem.{sz} %d0/%d2,(%a0)", 1); S(f"movem.{sz} -8(%a0),%d1-%d2", 2)
    S(f"movem.{sz} %d1-%d2,4(%a0)", 1)
# Memory shifts. qemu 8.2 reads "logical" from opcode bit 3 (part of the
# addressing mode here) and takes V of a memory asl from the old sign, so
# lsl/lsr use modes with bit 3 set, asr modes with it clear, and asl is
# left to the hand-written tests.
for op in ["rol", "ror", "roxl", "roxr"]:
    S(f"{op}.w (%a0)", 4); S(f"{op}.w -(%a0)", 1)
S("asr.w (%a0)", 5); S("asr.w -(%a0)", 2)
for op in ["lsl", "lsr"]:
    S(f"{op}.w (%a0)+", 5); S(f"{op}.w 4(%a0)", 2)
S("ext.w %d0", 4); S("ext.l %d0", 4); S("extb.l %d0", 4, cpu="68020"); S("swap %d0", 4)
S("exg %d0,%d1", 2); S("exg %d0,%d0", 1)
for imm in (0, 1, -1, 127, -128, 0x55): S(f"moveq #{imm},%d0", 1)
for op in ["mulu", "muls"]:
    S(f"{op}.w %d1,%d0", 8); S(f"{op}.w (%a0),%d0", 3)
    S(f"{op}.w #{value() & 0xffff},%d0", 3)
for op in ["divu", "divs"]:
    for imm in (1, 2, 3, 7, 10, 100, 255, 256, 1000, 0x7fff, 0x8000, 0xffff, 0xfff6):
        S(f"{op}.w #{imm},%d0", 5, divide=(op, imm))
for op in ["btst", "bchg", "bclr", "bset"]:
    for n in (0, 7, 8, 15, 31):
        S(f"{op} #{n},%d0", 2)
    S(f"{op} %d1,%d0", 6)
    for n in (0, 3, 7):
        S(f"{op} #{n},(%a0)", 2)
    S(f"{op} %d1,(%a0)", 4)
S("tas %d0", 3); S("tas (%a0)", 3)
for cc in CC:
    S(f"s{cc} %d0", 6); S(f"s{cc} (%a0)", 1)
    for sz in "bwl":
        S(f"cmp.{sz} %d1,%d0\n s{cc} %d2", 6)
        S(f"tst.{sz} %d0\n s{cc} %d2", 4)
        S(f"move.{sz} %d1,%d0\n s{cc} %d2", 3)
        S(f"add.{sz} %d1,%d0\n s{cc} %d2", 3)
        S(f"sub.{sz} %d1,%d0\n s{cc} %d2", 3)
        S(f"and.{sz} %d1,%d0\n s{cc} %d2", 2)
        S(f"cmpi.{sz} #{value() & 0x7f},%d0\n s{cc} %d2", 3)
        S(f"cmp.{sz} %d1,%d0\n move.l %d2,%d1\n s{cc} %d2", 2)
        S(f"cmp.{sz} %d1,%d0\n moveq #3,%d1\n s{cc} %d2", 2)
        S(f"cmp.{sz} %d1,%d0\n addq.l #1,%a1\n s{cc} %d2", 2)
    if cc not in ("t", "f"):
        S(f"cmp.w %d1,%d0\n b{cc}.s 1f\n moveq #1,%d2\n1:", 5)
        S(f"tst.l %d0\n b{cc}.s 1f\n moveq #1,%d2\n1:", 4)
        S(f"subq.b #1,%d0\n b{cc}.s 1f\n moveq #1,%d2\n1:", 4)
        S(f"b{cc}.s 1f\n moveq #1,%d2\n1:", 4)
        S(f"cmpa.w %d1,%a1\n nop", 0)
    S(f"andi.w #7,%d1\n1: subq.b #1,%d0\n db{cc} %d1,1b", 4)
    S(f"andi.w #7,%d1\n1: add.l %d0,%d0\n db{cc} %d1,1b", 2)
S("move.w %d0,%ccr", 5); S("move.w (%a0),%ccr", 2)
for imm in (0, 0x1f, 0x15, 0x0a, 0x10, 1):
    S(f"andi.b #{imm},%ccr", 2); S(f"ori.b #{imm},%ccr", 2); S(f"eori.b #{imm},%ccr", 2)
S("move.b %d0,(%a0)+\n move.b %d1,(%a0)+\n move.w (%a1)+,%d2", 2)
S("add.w (%a0)+,%d0\n addx.w %d1,%d2", 3)
S("sub.l %d1,%d0\n subx.l %d2,%d2", 4)
S("add.l %d1,%d0\n roxr.l #1,%d0", 3)
S("lsl.w #1,%d0\n roxl.w #1,%d1", 3)

def divide_ok(op, imm, d0):
    if op == "divu":
        return d0 // imm <= 0xffff
    a = d0 - (1 << 32) if d0 >> 31 else d0
    b = imm - (1 << 16) if imm >> 15 else imm
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0): q = -q
    return -0x8000 <= q <= 0x7fff

cases = []
for cpu, text, runs, small_d1, divide in snips:
    for _ in range(runs):
        d0, d1, d2 = value(), value(), value()
        if small_d1:
            d1 = rnd.choice([0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 0x148]) if rnd.random() < 0.8 else rnd.getrandbits(7)
        if divide:
            for _ in range(50):
                if divide_ok(divide[0], divide[1], d0): break
                d0 = rnd.getrandbits(rnd.choice([8, 16, 20, 24]))
                if divide[0] == "divs" and rnd.random() < 0.5: d0 = (-d0) & 0xffffffff
            else:
                continue
        cases.append((cpu, text, d0, d1, d2, rnd.getrandbits(5), rnd.getrandbits(32)))

OUT = 18
asm = [".text", ".globl _start", "_start:", " lea out,%a6"]
for n, (cpu, text, d0, d1, d2, ccr, seed) in enumerate(cases):
    for i in range(12):
        asm.append(f" move.l #{mix(seed, i)},win+{4 * i}")
    asm += [" lea win+16,%a0", " lea win+32,%a1",
            f" move.l #{d0},%d0", f" move.l #{d1},%d1", f" move.l #{d2},%d2",
            f" move.w #{ccr},%ccr", f"c{n}_s:", " " + text, f"c{n}_e:",
            " move.w %ccr,%d7", " move.l %d0,(%a6)+", " move.l %d1,(%a6)+", " move.l %d2,(%a6)+",
            " move.l %d7,(%a6)+", " suba.l #win+16,%a0", " move.l %a0,(%a6)+",
            " suba.l #win+32,%a1", " move.l %a1,(%a6)+"]
    for i in range(12):
        asm.append(f" move.l win+{4 * i},(%a6)+")
asm += [" moveq #4,%d0", " moveq #1,%d1", " move.l #out,%d2", f" move.l #{OUT * 4 * len(cases)},%d3", " trap #0",
        " moveq #1,%d0", " moveq #0,%d1", " trap #0",
        ".bss", "win: .space 48", f"out: .space {OUT * 4 * len(cases)}"]
open("vec.s", "w").write("\n".join(asm) + "\n")
subprocess.check_call(["m68k-linux-gnu-as", "-m68020", "-o", "vec.o", "vec.s"])
subprocess.check_call(["m68k-linux-gnu-ld", "-o", "vec.elf", "vec.o"])
subprocess.check_call(["m68k-linux-gnu-objcopy", "-O", "binary", "-j", ".text", "vec.elf", "vec.text"])
syms = {}
for line in subprocess.check_output(["m68k-linux-gnu-nm", "vec.elf"], text=True).splitlines():
    a, _, name = line.split()
    syms[name] = int(a, 16)
text = open("vec.text", "rb").read()
result = subprocess.run(["qemu-m68k", "./vec.elf"], capture_output=True, check=True).stdout
assert len(result) == OUT * 4 * len(cases), (len(result), len(cases))
lines = []
for n, (cpu, _, d0, d1, d2, ccr, seed) in enumerate(cases):
    code = text[syms[f"c{n}_s"] - syms["_start"]:syms[f"c{n}_e"] - syms["_start"]]
    o = struct.unpack(">18I", result[OUT * 4 * n:OUT * 4 * (n + 1)])
    changed = " ".join(f"{i:x}:{o[6 + i]:x}" for i in range(12) if o[6 + i] != mix(seed, i))
    lines.append(f"{cpu} {code.hex()} {d0:x} {d1:x} {d2:x} {ccr:x} {seed:x} > {o[0]:x} {o[1]:x} {o[2]:x} {o[3] & 0x1f:x} {o[4]:x} {o[5]:x} {changed}".rstrip())
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
print(len(snips), "snippets", len(cases), "cases")
