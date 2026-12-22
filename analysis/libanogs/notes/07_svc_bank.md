# libanogs.so — Raw Syscall / SVC Surface

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## What this note proves

I cannot count syscalls in a stripped Thumb binary by scanning bytes for a 16-bit pattern and calling it a day. The raw aligned halfword scan finds 135 `0xDFxx` Thumb halfwords and 2 `0xDFxxxxxx` ARM words in `.text` (`analysis/evidence/libanogs/svc_scan2.txt`), but most of those bytes are data inside literals, not executed SVC instructions. Ghidra's linear instruction listing is the defensible count: **2 SVC instructions** in `libanogs.so`, both outside a recognised function. That is a large delta from Lixense's count of 114 SVC sites for the OB54 build. The honest reading is that this PC-emulator `libanogs.so` build does not present the same raw SVC bank in a statically executable form; instead it routes nine syscalls through the libc `syscall()` import, and keeps the kill/anti-debug surface in normal libc imports (`kill`, `ptrace`, `prctl`, etc.).

## Worked example — `FUN_002cdd78` routes its kernel calls through the libc `syscall()` import

`FUN_002cdd78` is the `libanogs.so` function that carries four of the nine libc `syscall()` call instructions; it also calls `dlopen`, `dlsym`, and `__cxa_atexit`, so it looks like the runtime resolver/loader path rather than a dedicated syscall stub bank. Four call-order lines from the Ghidra instruction listing `analysis/evidence/libanogs/anogs_snap.txt`:

```text
002cf278   bl 0x002b1e70                        -> dlopen   [in FUN_002cdd78@002cdd78]
002cf2ca   bl 0x002b1e74                        -> dlsym    [in FUN_002cdd78@002cdd78]
002cf80c   blx 0x003a8e80                       -> syscall  [in FUN_002cdd78@002cdd78]
002d3dca   blx 0x003a8e80                       -> syscall  [in FUN_002cdd78@002cdd78]
```

Line 1 calls the `dlopen` PLT stub at `0x002b1e70`, loading a shared object at runtime. Line 2 calls the `dlsym` PLT stub at `0x002b1e74`, resolving a symbol from that handle. Line 3 calls the libc `syscall` PLT entry at `0x003a8e80`, invoking a kernel syscall with the request number placed in a register by surrounding code. Line 4 is a second `syscall` call in the same function at a different flattened branch. In plain terms: this function opens a library, looks up symbols, and issues raw kernel syscalls through libc instead of through inline `svc` instructions.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Ghidra finds only 2 SVC instructions | The linear instruction listing sees two raw supervisor calls in the whole library. | `00071ef6 svc 0xd3`, `00074c7a svc 0xda`, both outside a recovered function (`anogs_snap.txt` `SVC TOTAL: 2`). |
| Raw byte-pattern count is not a syscall count | The `0xDFxx` byte scan over-reports because literal pools and data look like SVC halfwords. | `svc_scan2.py`: 135 Thumb halfwords, 2 ARM words; candidates include `0x0e04e2 imm=0x00`, `0x0f083c imm=0x00`, `0x0f5138 imm=0x00`. |
| The syscall path is libc `syscall()` | The library imports `syscall` and calls it through the PLT instead of inline SVCs. | 9 call instructions in 5 functions; `FUN_002cdd78` carries 4 of them; PLT `syscall@0x003a8e80`. |
| Kill and anti-debug use normal libc imports | The termination and debugging surface is ordinary imported functions, not raw SVC entries. | `FUN_000ebc9c` kill at `0x000ec146` via PLT `kill@0x003a8b30`; `FUN_0016be28` two kills plus `ptrace`; `FUN_0036d354` thunk. |
| Memory-protection calls are imported libc | Mapping and protection calls are ordinary imports called through the PLT. | `mprotect` 21 calls, `mmap` 10 calls, `cacheflush` 14 calls (`anogs_snap.txt`). |

### Evidence — Ghidra instruction count

From `analysis/evidence/libanogs/anogs_snap.txt` (`SVC TOTAL` section):

```text
SVC TOTAL: 2
SVC LINES (first 30 of 2):
  00071ef6   svc 0xd3                     svc  [in ?]
  00074c7a   svc 0xda                     svc  [in ?]
```

Both addresses fall in `.text` (`.text` Ghidra range `0x000e55e0-0x003a8a63`) but were not assigned to a function by analysis. The SVC immediate values `0xd3` (211) and `0xda` (218) are ARM Linux syscall numbers; on ARM EABI `0xd3` is `set_robust_list`-class and `0xda` is `getcpu`-class in the generic table, which does not match an obvious detection action. They may be dead code or data interpreted as instructions; I offer no runtime proof of either.

### Evidence — raw scan (candidate only)

`tools/svc_scan2.py` output header:

```text
libanogs.so text Thumb SVC halfwords: 135 ARM SVC words: 2
libanort.so  text Thumb SVC halfwords: 111 ARM SVC words: 53
```

For `libanogs.so`, first candidates include `0x0e04e2 imm=0x00`, `0x0f083c imm=0x00`, `0x0f5138 imm=0x00`, `0x0fa230 imm=0x8c`, `0x0fa234 imm=0x4e`. They cluster in `.rodata`-adjacent literal pools and are not accompanied by syscall setup code. Do not cite 135 as a syscall count.

### Evidence — libc `syscall()` call sites

`libanogs.so` imports `syscall` and has 9 call instructions in 5 functions (from `analysis/evidence/libanogs/anogs_snap.txt`):

```text
001632ac   blx 0x003a8e80   -> syscall   [in caseD_1631d0@001631d0]
0017093a   blx 0x003a8e80   -> syscall   [in FUN_001708e8@001708e8]
0017096a   blx 0x003a8e80   -> syscall   [in FUN_001708e8@001708e8]
001c0004   blx 0x003a8e80   -> syscall   [in caseD_1bff1c@001bff1c]
002cf80c   blx 0x003a8e80   -> syscall   [in FUN_002cdd78@002cdd78]
002d3dca   blx 0x003a8e80   -> syscall   [in FUN_002cdd78@002cdd78]
002d3dda   blx 0x003a8e80   -> syscall   [in FUN_002cdd78@002cdd78]
002d3e92   blx 0x003a8e80   -> syscall   [in FUN_002cdd78@002cdd78]
003a8e88   ldr pc,[r12,#0xd08]! -> syscall [in syscall@003a8e80]
```

`FUN_002cdd78` carries four of the eight real call sites. `FUN_002cdd78` also shows `dlopen`/`dlsym` and `dladdr` calls in the same function family, so it looks like a runtime resolver/loader path rather than a dedicated syscall bank. I did not recover the syscall numbers passed to these calls; they are runtime values in flattened code.

### Evidence — wrappers around kill and memory protection

The kill path is not implemented via inline SVC at all in this build:

- `FUN_000ebc9c` calls `kill` through PLT `0x003a8b30` at `0x000ec146`.
- `FUN_0016be28` has two `kill` calls (`0x0016be4c`, `0x0016be70`) and a `ptrace` call (`0x0016be68`).
- `FUN_0036d354` is a thunk ending in `bx r12` at `0x003a8956`; Ghidra resolved the target to `kill`.

`mprotect` is called 21 times, `mmap` 10 times, `cacheflush` 14 times. These are normal libc imports, not an inline syscall table.

## Why this matters for the PC delta

Lixense's OB54 analysis proved a dynamic 32-stub raw SVC bank (`sub_381A40`..`sub_382410`, table `off_3A08D4`, master `sub_35D858`). In this PC-emulator build:

- the `.text` is identical to the stale local copy, so this is not a fresh compile artifact of the same source;
- the export count and string table are the same shape;
- but Ghidra finds 2 SVC instructions, not 114/32, and the syscall path is the `syscall()` libc import.

Two possible explanations remain open: (a) the build uses libc syscalls instead of the dynamic bank; (b) the bank exists in a data-encoded form and is materialised at runtime — I found no decoded table in the static project. This repo does not claim the runtime syscall count; it reports the static instruction count.

## What this note does not prove

- The runtime syscall set of `libanogs.so` on the emulator.
- Whether the raw SVC bank is decoded at runtime.
- That the two SVC instructions execute at all.

## Reproduce

```bash
python tools/svc_scan2.py 0xd55e0 0x2c3484 libanogs.so libanort.so
grep -n "SVC TOTAL\|svc \|-> syscall \|-> kill \|-> ptrace " analysis/evidence/libanogs/anogs_snap.txt
```
