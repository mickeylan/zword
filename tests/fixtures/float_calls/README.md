# Floating-point calls and frame saves

Fixtures of the floats-and-saves layer (`src/decompile/float_calls.rs`), read by `tests/float_calls.rs`. They are analysed only, never run.

Built with clang 20 and lld 20 on Ubuntu 24.04:

```sh
clang-20 --target=x86_64-linux-gnu -O2 -fno-math-errno -shared -fPIC -nostdlib \
  --ld-path=/usr/bin/ld.lld-20 -o floats.so floats.c
clang-20 --target=x86_64-w64-windows-gnu -O2 -shared -nostdlib \
  --ld-path=/usr/bin/ld.lld-20 -Wl,--entry=entry -Wl,--export-all-symbols \
  -o saves_win.dll saves_win.c
```

- `floats.so`: `call_blend`, `use_hyp` and `call_third` pass `double` and `float` arguments in XMM registers by value class; `call_ints` and `keep` realign the stack with `push rax`, which `call_blend` and `use_hyp` drop again with `pop rax` before returning a `double` in XMM0.
- `saves_win.dll`: `keep6` and `keep67` save XMM6 to XMM8 in the prologue (`movaps [rsp + n], xmm6`, named by `UWOP_SAVE_XMM128` codes) and hand the address of a frame array to `take`.
