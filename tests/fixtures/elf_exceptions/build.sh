#!/bin/sh
# Build only. Neither shared object is loaded or run.
set -eu
out=${1:?usage: build.sh <output directory>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
tmp=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -f "$tmp/cold.o" "$tmp/hot.o" "$tmp/sections.list"; rmdir "$tmp"' EXIT
flags="-O2 -g0 -fPIC -fexceptions"
link="-shared -nostdlib -Wl,--build-id=none -Wl,--eh-frame-hdr"
g++-13 $flags $link -fno-reorder-blocks-and-partition "$here/gcc-pad.cpp" -o "$out/gcc-pad.elf"

# Put the cleanup in a cold part, then keep it hot and split off the
# retry instead. Clang 18 numbers the retry block 2 and the cleanup 3.
clang++-18 $flags -fsplit-machine-functions -mllvm -mfs-split-ehcode=true \
    -c "$here/clang-split.cpp" -o "$tmp/cold.o"
printf '!hot_pad_sample\n!!0 1 4 3\n' > "$tmp/sections.list"
clang++-18 $flags -Dsplit_sample=hot_pad_sample -fbasic-block-sections=list="$tmp/sections.list" \
    -c "$here/clang-split.cpp" -o "$tmp/hot.o"
clang++-18 $link -fuse-ld=lld "$tmp/cold.o" "$tmp/hot.o" -o "$out/clang-split.elf"
nm "$out/clang-split.elf" | grep -q ' t split_sample\.cold$'
nm "$out/clang-split.elf" | grep -q ' t hot_pad_sample\.cold$'
sha256sum "$out/gcc-pad.elf" "$out/clang-split.elf"
