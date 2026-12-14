# ELF x86-64 exception and split-function fixtures

The two shared objects were built from the adjacent sources for static
inspection by [the integration tests](../../elf_exceptions.rs). Neither
object links the C++ runtime or includes its startup code. The imported
functions remain unresolved. Do not load or run either file.

Rebuild with `sh build.sh <output-directory>` on Ubuntu 24.04 using
GCC 13.3, GNU binutils 2.42 and Clang/LLD 18.1.3. Both compilers use
`-O2 -fPIC -fexceptions`. The recipe omits build IDs, retains symbols
and checks that Clang emitted both cold fragments. No profile collection
or execution is needed.

| File | Bytes | SHA-256 |
|---|---:|---|
| `gcc-pad.elf` | 14,496 | `a4e5621194c43472d419cedf102dc3d3eb70e3e5764b5148c8f88b8d7a40d616` |
| `clang-split.elf` | 3,872 | `4355f8f10ead0108dda27f3ffea93df4a705438962aca3fbba7642603165d7b7` |

## GCC cleanups

`gcc-pad.cpp` disarms its guard on ordinary return. The destructor runs
its probe only on the exception path. GCC keeps each cleanup in the
same function with `-fno-reorder-blocks-and-partition`. The first two
destructors deliberately store specific registers using inline assembly.

| Export | Entry | LSDA | Landing pad | Evidence in the cleanup |
|---|---:|---:|---:|---|
| `defined_pad` | `0x1050` | `0x2114` | `0x1062` | Store RAX, the exception object |
| `undefined_pad` | `0x1080` | `0x2120` | `0x1092` | Store RCX before any instruction sets it |
| `float_pad` | `0x10b0` | `0x212c` | `0x10c2` | MOVSD, ADDSD and MOVSD using the floating-point controls |

The RCX read should make the enclosing function partial. The other two
cleanups should have no undefined live-in. Two negative cases modify
private copies of the first LSDA. They move its first call-site range
outside the FDE or its second range before the end of the first. The
reader must report the stop at that row and retain any pad already seen.

## Clang split functions

The two functions in `clang-split.elf` come from the same source. The
first build uses `-fsplit-machine-functions -mllvm -mfs-split-ehcode=true`
to move the exception path into its own fragment. The second uses
Clang's basic-block section list to move only the retry path. Its landing
pad stays in the hot fragment.

| Export | Entry | Cold entry | LSDA headers | LPStart | Pad |
|---|---:|---:|---|---:|---:|
| `split_sample` | `0x14e0` | `0x14f5` | `0x3c0`, `0x3d0` | `0x14f5` | `0x14f6` |
| `hot_pad_sample` | `0x1510` | `0x1534` | `0x3e0`, `0x3f4` | `0x1510` | `0x1522` |

Both pairs of headers describe one action-table start per function.
The declared call-site spans of the first headers include the second
headers. That layout should leave both exports complete. The first
cold part is associated with its parent by the landing pad, the second
by the jump from `0x153b` to `0x1520`. Both are partial when inspected
alone. The addresses above can be checked with `nm -an`, `objdump -d`,
`readelf -wf` and `readelf -x .gcc_except_table`.
