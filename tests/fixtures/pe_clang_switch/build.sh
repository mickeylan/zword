#!/bin/sh
# Build only. The tests inspect the DLLs as data.
set -eu
cd "$(dirname "$0")"
for opt in O0 O2; do
    clang-20 --target=x86_64-w64-windows-gnu -"$opt" -g0 -nostdlib -shared \
        --ld-path=/usr/bin/ld.lld-20 -Wl,--no-insert-timestamp -Wl,-s \
        -o "switch-$opt.dll" replay_switch.c entry.c
done
