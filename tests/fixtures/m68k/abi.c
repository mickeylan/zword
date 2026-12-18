/* GCC output with a frame pointer, a pointer result and saved registers,
 * for zword's 68000 calling-convention tests. Loaded at 0x8000.
 *
 *   m68k-linux-gnu-gcc -m68000 -O1 -ffreestanding -fno-builtin -nostdlib \
 *       -fno-omit-frame-pointer -Wl,-Ttext=0x8000 -Wl,-e,entry -o abi.elf abi.c
 *   m68k-linux-gnu-objcopy -O binary -j .text abi.elf abi.bin
 */

struct node {
    struct node *next;
    int value;
};

/* A pointer result: this target returns it in A0, with a copy in D0. */
__attribute__((noinline)) struct node *find(struct node *list, int value) {
    while (list && list->value != value)
        list = list->next;
    return list;
}

__attribute__((noinline)) int total(const struct node *list) {
    int sum = 0;
    for (; list; list = list->next)
        sum += list->value;
    return sum;
}

__attribute__((noinline)) int weigh(int first, int second, int third) {
    return first * 3 + second * 5 + third;
}

int entry(struct node *list, int key) {
    struct node *hit = find(list, key);
    if (!hit)
        return -1;
    return weigh(hit->value, total(list), key);
}
