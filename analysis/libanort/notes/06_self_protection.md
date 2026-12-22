# libanort.so — Self-Protection and Guard-Specific Checksum Paths

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## Summary

`libanort.so` is a guarded library with three visible self-protection mechanisms:

1. **The `xx0..f` save-context trampolines and `ELF_HOOK_BRIDGE_stub0..11` slots** — 16 trampolines at `0x8add1`–`0x985ad` and 12 zero-filled 96-byte bridge slots at `0x85f81`–`0x88a79`. The trampolines save `r0-r12`, `lr`, APSR and `d0-d31`, call helpers, restore, and branch. The bridge slots are exportable padding; a runtime loader or integrity mechanism is expected to write them, but this capture shows them empty.
2. **Guarded checksum verification** — the library computes a checksum over its own/mapped code and invokes `kill(getpid(), 9)` through `FUN_0011a7c4` / `FUN_0011a870` on mismatch (the `mmap` RW -> `kill` -> `mprotect` RX shape in `05_kill_chain.md`). Lixense describes this as a checksum VM; in our build the static evidence is the checksum-like helper chain (`FUN_000e237c`, `FUN_0010a186`, `FUN_00128970`, `FUN_0012897c`) plus the `kill(getpid(),9)` pair.
3. **107 in-function SVC instructions** (109 total in Ghidra's listing) — 106 functions carry at least one `svc 0`, including the entire `FUN_0010a186`–`FUN_0010f5c8` range (roughly 16-byte stride syscall stubs). This is the raw syscall bank; it is large and clearly generated rather than hand-written.

## Evidence

### `xx*` trampoline structure (`analysis/evidence/libanort/anort_exports_disasm.txt`)

`xx0` is representative (66 bytes, Thumb):

```
; prologue: push.w {r0-r12, lr}; mrs <reg>, apsr; vpush {d0-d15}; vpush {d16-d31}
; bl        0x...  (helper 1)
; vpop ...; msr apsr, <reg>; pop {r0-r12, lr}
; bl        0x...  (helper 2)
; add sp, #...; ldr lr, [sp], #4; b.w ...
```

The same 66-byte shape repeats at all 16 `xx*` exports (`xx0` `0x8add1`, `xx1` `0x8bc35`, `xx2` `0x8ca99`, `xx3` `0x8d8fd`, `xx4` `0x8e761`, `xx5` `0x8f5c5`, `xx6` `0x90429`, `xx7` `0x9128d`, `xx8` `0x920f1`, `xx9` `0x92f55`, `xxa` `0x93db9`, `xxb` `0x94c1d`, `xxc` `0x95a81`, `xxd` `0x968e5`, `xxe` `0x97749`, `xxf` `0x985ad`). This is the standard Android unwind-bridge/context trampoline contract; combined with `unwind_xx_info_query` (`0xb0733`) and `unwind_xx_ioctl` (`0xb09bf`) it forms a self-contained stack-unwind bridge.

`ELF_HOOK_BRIDGE_stub0..11` at `0x85f81`, `0x862bd`, `0x86365`, `0x86681`, `0x86e7d`, `0x87679`, `0x87975`, `0x87cb1`, `0x88199`, `0x884e1`, `0x889bd`, `0x88a79` are 96 bytes of zero bytes (`movs r0, r0`) in the file. They are not populated in the static image.

### Guard-specific checksum VM call sites

The evidence for the guard checksum path is layered:

- **`FUN_000e237c`** (Ghidra `0x000e237c`, rva `0xd237c`) initialises 64 regions (`uVar4 != 0x40`) with 0x400-byte/0x1000-byte fills:

  ```c
  iVar3 = *(int *)(iVar1 + uVar4 * 4);
  do {
    iStack_1c = iStack_1c * (int)&iStack_1c + iVar3;
    *(int *)(iVar3 + uVar7) = iStack_1c;
    uVar7 = uVar7 + 4;
  } while (uVar7 < uVar5);
  ```

  It then calls `FUN_000e2f60` and, on a second pass, invokes a stack-loaded function pointer `(*cStack000000b4)(*(int *)(iVar1 + 0x70), ...)` and checks a counter difference. The 64 region descriptors live at `DAT_000e2420 + 0xe23ee` (i.e., a pointer table in `.data`). This is a VM/region initialiser: 64 regions, generated code/state, then dispatch.

- **`FUN_0010a186` / `FUN_00128970` / `FUN_0012897c`** — the byte-table accessor used to read encoded bytes one index at a time (`byte *FUN_0010a186(int param_1)`). It is called from the `xx*`/string layer; the two base getters return tables whose addresses are resolved at runtime.

- **The `kill(getpid(), 9)` pair** — `FUN_0011a7c4` at `0x0011a82e` and `FUN_0011a870` at `0x0011a8da`, each preceded by `mmap(0x1000, RW, PRIVATE|ANON)` and `getpid()`, followed by `mprotect(..., 5)`. The `kill` call arguments are literal `(__pid_t, 9)`, proven in `anort_key_clean.txt`.

- **The `unwind_xx_*` exports** — `unwind_xx_info_query` at `0x0b0733` (652 bytes) and `unwind_xx_ioctl` at `0x0b09bf` (1806 bytes). `unwind_xx_info_query` returns via `FUN_001259c8()` / `FUN_00125b70(...)`. `unwind_xx_ioctl` is a flattened dispatcher. These are exported entry points for the unwind bridge and are likely what guard/unwind callers hit.

- **`FUN_002...`-style table lookups** — `g_acf_array` (54 pointers, `.data`) and `g_aco_array` (21 zero-initialised pointers, `.bss`) are the exported configuration/control arrays. The exact consumer of each table entry was not recovered.

### SVC bank

From `analysis/evidence/libanort/anort_deep.txt`:

- Ghidra listing total: **109** `svc 0x0` sites (`anort_snap.txt`).
- SVCs inside recognised functions: **107** across **106** functions (`anort_deep.txt` header `SVC BY FUNCTION (total=107)`).
- The densest block is `FUN_0010a186` through `FUN_0010f5c8` — ~90 consecutive functions, each with one `svc 0`, 0xDA or 0x20-bytes apart. This is a generated raw syscall stub bank. Addresses include `0x0010a238`, `0x0010a312`, `0x0010a3ec`, …, `0x0010f686`; the last two listed are `FUN_0012640c` (`svc=1`) and `FUN_00126534` (`svc=1`).
- `FUN_00032f38` has 2 SVCs; `FUN_0001f7b8`, `FUN_00033184`, `FUN_000e237c` each have 1; the rest are in the dense block.

Unlike `libanogs.so` (Ghidra found 2 SVC instructions), `libanort.so` contains the actual raw SVC bank in this build. This is an asymmetric split: `libanort` is the syscall/guard layer, `libanogs` is the scan/report layer.

### `kill` and anti-debug

- `kill` call lines: 5 total (see `05_kill_chain.md`).
- `ptrace` call line: `FUN_0012e2a2` (`0x0012e2d2`), PLT `ptrace@0x0014a950`.
- `prctl(4,1,0,0,0)` in `FUN_00138ca4` (`0x00138cf8`).
- `sigaction` twice in `FUN_0009142e` (`0x00091af6`, `0x00091cba`).
- `cacheflush` in `FUN_0002ab18`, `FUN_0002bc18`, `FUN_000992d8`, `FUN_000e305c` (6 call lines): cache maintenance around generated code.
- `mprotect` in `FUN_000a9282`, `FUN_0011a7c4`, `FUN_0011a870`, `FUN_0011c9b0`, `FUN_0011ad98` (6 call lines including PLT).

## What this proves

- `libanort` contains a generated raw SVC bank (109 Ghidra SVC instructions, 107 in-function, 106 functions).
- A 64-entry region initialiser (`FUN_000e237c`) generates/fills code or state and then dispatches through a function pointer.
- Two functions pair an RW `mmap`, `getpid()`, `kill(pid, 9)`, and `mprotect(RX)`; this is the self-termination shape.
- 16 exported context-save trampolines and 12 empty bridge slots are present.

## What this does not prove

- The exact checksum algorithm or the input covered by the guard checksum (self `.text`, mapped `libanogs.so`, or both).
- That `ELF_HOOK_BRIDGE_stub*` is populated at runtime (it is empty in the static file).
- The mapping of the 64 regions in `FUN_000e237c` or the roles of `g_acf_array` / `g_aco_array` entries.

## Reproduce

```bash
python tools/svc_scan2.py 0xd55e0 0x2c3484 libanogs.so libanort.so
grep -n "SVC BY FUNCTION" analysis/evidence/libanort/anort_deep.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 000e237c 0010a186 0011a7c4 0011a870 000a9282
```
