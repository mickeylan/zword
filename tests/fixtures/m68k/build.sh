#!/bin/sh
# Rebuild rom.bin, prog.bin, results.bin and abi.bin (see README.md for the
# toolchain).
set -eu
cd "$(dirname "$0")"
m68k-linux-gnu-as -m68000 -o rom.o rom.s
m68k-linux-gnu-ld -Ttext=0 --oformat binary -o rom.bin rom.o
m68k-linux-gnu-gcc -m68000 -O1 -ffreestanding -fno-builtin -nostdlib \
    -fomit-frame-pointer -Wl,-Ttext=0x400000 -Wl,-e,entry -Wl,--build-id=none \
    -o prog.elf prog.c
m68k-linux-gnu-objcopy -O binary -j .text -j .rodata prog.elf prog.bin
m68k-linux-gnu-as -m68000 -o results.o results.s
m68k-linux-gnu-ld -Ttext=0x1000 --oformat binary -o results.bin results.o
m68k-linux-gnu-gcc -m68000 -O1 -ffreestanding -fno-builtin -nostdlib \
    -fno-omit-frame-pointer -Wl,-Ttext=0x8000 -Wl,-e,entry -Wl,--build-id=none \
    -o abi.elf abi.c
m68k-linux-gnu-objcopy -O binary -j .text abi.elf abi.bin
rm -f rom.o prog.elf results.o abi.elf
