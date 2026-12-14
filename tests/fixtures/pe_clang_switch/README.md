# PE x64 relative switch fixtures

These DLLs exercise the dispatch forms reported in issue #16 using a separate unsigned sensor calibration example. Inspect them as data only.

`adjust_sample` selects among eight calculations using the low three bits of its first argument. The export begins at `0x180001000`. Both builds use a table of signed 32-bit displacements from the table base at `0x180002000` in `.rdata`.

| DLL | Dispatch |
| --- | --- |
| `switch-O0.dll` | Seven table entries. A guard branches to the separate default at `0x180001096`. The selector is saved to and reloaded from the stack. The indirect jump is at `0x180001030`. |
| `switch-O2.dll` | Eight entries, including the default expression at index 7. The mask bounds the index without a comparison. The indirect jump is at `0x180001013`. |

Rebuild with `sh build.sh` on Ubuntu 24.04 using Clang 20.1.2 and LLD 20.1.2. The target is `x86_64-w64-windows-gnu`. The build links `replay_switch.c` and the small DLL entry point in `entry.c` without the C runtime and suppresses the link timestamp. The layout tests depend on this compiler version.

## SHA-256

```
8110a9981c1bec42bd086ebd2a20cdf540735294ff9afbc0491dbb2c0e62d8f4  switch-O0.dll
5a8dc2844a1f2742d68c000ce89adec65f2445f207ef2e49bb4eca9d9bf3d868  switch-O2.dll
```
