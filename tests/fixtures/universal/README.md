# Universal Mach-O fixture

`x1-universal.macho` has the three slices of macOS 27 `/bin/ls`: x86_64
(index 0), arm64e (index 1) and arm64e.x1 (index 2, `cpu_subtype`
0x8000000c). `tests/universal_slices.rs` uses it.

It was built by a real toolchain from `universal.c` (Ubuntu clang 18.1.3 and
ld64.lld 18 in WSL Ubuntu 24.04), then assembled by `generate.py`:

```text
for t in x86_64 arm64e; do
  clang-18 -target $t-apple-macos13 -O1 -c universal.c -o $t.o
  ld64.lld-18 -arch $t -platform_version macos 13.0 13.0 -e _main \
      -undefined dynamic_lookup -o $t.thin $t.o
done
python3 generate.py x86_64.thin arm64e.thin x1-universal.macho
```

ld64.lld 18 writes `CPU_SUBTYPE_ARM64_ALL` for an arm64e link, so
`generate.py` gives the thin headers of slices 1 and 2 the subtypes of their
fat entries. Slice 2 is the arm64e image with only its subtype changed: it
stands for an arm64e.x1 slice whose code is arm64e's, so its rows and
pseudocode are the arm64e slice's. It is not a real arm64e.x1 image, of
which none was available when it was built; no real one is committed. `llvm-lipo-18 -info` lists
the slices as `x86_64 arm64e unknown(16777228,12)`.

SHA-256: `404baf8d95f74b55b2478d1a084a6f862b27d651f8209e09298e6e78152a0bc6`.
