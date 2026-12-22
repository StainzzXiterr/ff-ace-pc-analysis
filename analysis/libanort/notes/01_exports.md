# libanort.so — Exported API Surface

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`, size 1,579,092).
Address convention: Ghidra address = ELF virtual address + `0x10000`; Thumb bit cleared in symbol names.

## What this note proves

The current `libanort.so` exports **35 defined dynamic symbols**. The stale local build exported only 6. The 29 new symbols are `___cxa` (30 bytes), 12 `ELF_HOOK_BRIDGE_stub0` … `ELF_HOOK_BRIDGE_stub11` (96 bytes each), and 16 `xx0` … `xxf` (66 bytes each). The original 6 are `JNI_OnLoad`, `g_acf_array`, `g_aco_array`, `tp_syscall_imp`, `unwind_xx_info_query`, `unwind_xx_ioctl`. Two of the new groups are ABI scaffolding: the bridge stubs are all-zero padding slots (valid `movs r0, r0` encodings), and the `xx*` entries are save-all-registers trampolines. `g_acf_array` is a 216-byte pointer table in `.data`; `g_aco_array` is an 84-byte zero-initialised table in `.bss`. The export surface is how I can tell the PC build's guard library is a materially new build rather than the old one with new offsets.

## Worked example — `JNI_OnLoad` registers seven native methods through the JNI vtable

`JNI_OnLoad` is the entry Android calls when the game loads `libanort.so`; it sits at ELF value `0xfb49` (Ghidra `0x0001fb48`, RVA `0xfb48`, 1128 bytes). Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt` show its registration step:

```c
FUN_00117680(DAT_0001ffac + 0x1fdd0);
iVar5 = (**(code **)(*param_1 + 0x18))(param_1, piStack_34, 0x10004);
FUN_001230de(piVar2, iStack_2c, 1);
uVar3 = (**(code **)(*piStack_30 + 0x35c))(piStack_30, iStack_2c,
              DAT_0001ffa8 + 0x1fc20, 7);
```

Line 1 calls `FUN_00117680` with a pointer derived from `DAT_0001ffac`, a flattened setup helper that prepares the bridge state before any JNI work. Line 2 calls a `JNIEnv` vtable slot at offset `0x18` with version `0x10004`, the JNI 1.4 version constant, and stores the result through `piStack_34`. Line 3 calls `FUN_001230de` with a count argument of `1`, a helper that prepares the registration context. Line 4 calls the `RegisterNatives`-shaped vtable slot at offset `0x35c` with a class/descriptor pointer derived from `DAT_0001ffa8` and a method count of `7`. In plain terms: `JNI_OnLoad` checks the JNI version, prepares its state, and registers seven native methods with Java before returning `0x10004` or `-1`.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| 35 exports, not 6 | The current guard library exposes a much larger dynamic surface than the old local build. | Full table below; `anort_dynsym.txt`. |
| New bridge slots are empty in the static file | The 12 `ELF_HOOK_BRIDGE_stub*` symbols are exported slots with zero bytes of code. | 96 bytes each, all `00 00` (`movs r0, r0`), `anort_exports_disasm.txt`. |
| New `xx*` symbols are context-save trampolines | The 16 `xx0..xxf` exports save and restore the full register/FPU context around helper calls. | 66 bytes each, prologue `push.w {r0-r12, lr}`, `mrs` APSR, `vpush {d0-d15}`, `vpush {d16-d31}`. |
| Two exported data tables exist | `g_acf_array` and `g_aco_array` are exported tables whose sizes grew by 4 bytes each versus the old local build. | `g_acf_array` at `0x187bd4`, 216 bytes = 54 words, `.data`; `g_aco_array` at `0x1892d0`, 84 bytes = 21 words, `.bss`, zero-initialised. |
| `unwind_xx_*` exports are real functions | The unwind pair are normal exported functions alongside the trampolines. | `unwind_xx_info_query` at `0xb0733`, 652 bytes; `unwind_xx_ioctl` at `0xb09bf`, 1806 bytes. |

### Evidence — ELF dynamic exports (35)

From `analysis/evidence/libanort/anort_dynsym.txt` and `analysis/evidence/libanort/elf_sections.txt`:

| Symbol | dynsym value | Size | Kind |
|---|---:|---:|---|
| `JNI_OnLoad` | `0x0fb49` | 1128 | function |
| `___cxa` | `0x85f61` | 30 | function |
| `ELF_HOOK_BRIDGE_stub0` | `0x85f81` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub1` | `0x862bd` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub2` | `0x86365` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub3` | `0x86681` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub4` | `0x86e7d` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub5` | `0x87679` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub6` | `0x87975` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub7` | `0x87cb1` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub8` | `0x88199` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub9` | `0x884e1` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub10` | `0x889bd` | 96 | zero padding slot |
| `ELF_HOOK_BRIDGE_stub11` | `0x88a79` | 96 | zero padding slot |
| `xx0` | `0x8add1` | 66 | save-context trampoline |
| `xx1` | `0x8bc35` | 66 | save-context trampoline |
| `xx2` | `0x8ca99` | 66 | save-context trampoline |
| `xx3` | `0x8d8fd` | 66 | save-context trampoline |
| `xx4` | `0x8e761` | 66 | save-context trampoline |
| `xx5` | `0x8f5c5` | 66 | save-context trampoline |
| `xx6` | `0x90429` | 66 | save-context trampoline |
| `xx7` | `0x9128d` | 66 | save-context trampoline |
| `xx8` | `0x920f1` | 66 | save-context trampoline |
| `xx9` | `0x92f55` | 66 | save-context trampoline |
| `xxa` | `0x93db9` | 66 | save-context trampoline |
| `xxb` | `0x94c1d` | 66 | save-context trampoline |
| `xxc` | `0x95a81` | 66 | save-context trampoline |
| `xxd` | `0x968e5` | 66 | save-context trampoline |
| `xxe` | `0x97749` | 66 | save-context trampoline |
| `xxf` | `0x985ad` | 66 | save-context trampoline |
| `unwind_xx_info_query` | `0xb0733` | 652 | function |
| `unwind_xx_ioctl` | `0xb09bf` | 1806 | function |
| `tp_syscall_imp` | `0x128ec0` | 0 | function symbol |
| `g_acf_array` | `0x187bd4` | 216 | data, `.data` |
| `g_aco_array` | `0x1892d0` | 84 | data, `.bss` |

### Evidence — disassembly shape

`analysis/evidence/libanort/anort_exports_disasm.txt` (generated by `tools/anort_exdis.py`) shows:

- `ELF_HOOK_BRIDGE_stub0..11`: 96 bytes of `00 00` (`movs r0, r0` Thumb NOP). They are exportable slots with no code yet; a loader or runtime step is expected to populate them, but I made no runtime capture.
- `xx0` at `0x8add0`/file offset: the prologue is `push.w {r0-r12, lr}` style, `mrs` APSR, `vpush {d0-d15}` / `vpush {d16-d31}`, then `bl` to a helper, `vpop`, `msr APSR`, `pop`, a second helper call, stack adjustment, and a wide branch. This is a classic unwind-bridge / context-save trampoline pattern (the name `unwind_xx_*` nearby supports that reading).
- `unwind_xx_ioctl` at `0xb09bf` is a 1806-byte flattened dispatcher; `unwind_xx_info_query` at `0xb0733` is 652 bytes.

### Evidence — `g_acf_array` / `g_aco_array`

From `elf_sections.txt`:

```text
-- g_acf_array @ 187bd4 fileoff 17fbd4 --
  00187bd4  cd 10 0b 00 c9 ad 01 00 5d b6 01 00 e9 29 0b 00
  ...
-- g_aco_array  shndx=25 (.bss)  addr=001892d0  size=84 --
```

`g_acf_array` has 54 4-byte entries (216 bytes) in `.data`, with values in `.text`/`.rodata` ranges. `g_aco_array` has 21 4-byte entries (84 bytes) in `.bss` and is zero-initialised at load. I did not decode the exact table consumers in this pass; the sizes and sections are the proven facts.

## What this note does not prove

- Which component populates `ELF_HOOK_BRIDGE_stub*` at runtime.
- The semantics of the 54 entries in `g_acf_array` or the 21 entries in `g_aco_array`.
- That the PC emulator invokes any of these newly exported symbols.

## Reproduce

```bash
python tools/anort_exdis.py libanort.so anort_exports_disasm.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0010a186
grep -A2 -B1 "g_acf_array\|g_aco_array" analysis/evidence/libanort/elf_sections.txt
```
