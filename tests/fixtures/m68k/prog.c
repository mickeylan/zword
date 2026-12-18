/* A small freestanding program for zword's 68000 tests (compiled code,
 * no vector table; it is loaded at 0x400000).
 *
 *   m68k-linux-gnu-gcc -m68000 -O1 -ffreestanding -fno-builtin -nostdlib \
 *       -fomit-frame-pointer -Wl,-Ttext=0x400000 -Wl,-e,entry -o prog.elf prog.c
 *   m68k-linux-gnu-objcopy -O binary -j .text -j .rodata prog.elf prog.bin
 */

static const char greeting[] = "hello from 68000";

__attribute__((noinline)) unsigned length(const char *text) {
    unsigned count = 0;
    while (text[count])
        count++;
    return count;
}

__attribute__((noinline)) int sum(const short *values, int count) {
    int total = 0;
    for (int index = 0; index < count; index++)
        total += values[index];
    return total;
}

__attribute__((noinline)) int clamp(int value, int low, int high) {
    if (value < low)
        return low;
    if (value > high)
        return high;
    return value;
}

__attribute__((noinline)) unsigned mix(unsigned value, unsigned char amount) {
    value ^= value << 7;
    value ^= value >> amount;
    return value + ((unsigned short)value * 31u);
}

int entry(const short *values, int count) {
    int total = sum(values, count) + (int)length(greeting);
    return clamp((int)mix((unsigned)total, 5), -1000, 1000);
}
