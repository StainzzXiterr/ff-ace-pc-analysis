# libanogs.so — Raw Syscall / SVC Surface

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## Summary

You cannot count syscalls in a stripped Thumb binary by scanning bytes for a 16-bit pattern and calling it a day. The raw aligned halfword scan finds 135 `0xDFxx` Thumb halfwords and 2 `0xDFxxxxxx` ARM words in `.text` (`analysis/evidence/libanogs/svc_scan2.txt`), but most of those bytes are data inside literals, not executed SVC instructions. Ghidra's linear instruction listing is the defensible count: **2 SVC instructions** in `libanogs.so`, both outside a recognised function:

```
00071ef6   svc 0xd3   svc  [in ?]
00074c7a   svc 0xda   svc  [in ?]
```

That is a large delta from Lixense's count of 114 SVC sites for the OB54 build. The honest reading is that this PC-emulator `libanogs.so` build does not present the same raw SVC bank in a statically executable form; instead it routes nine syscalls through the libc `syscall()` import, and keeps the kill/anti-debug surface in normal libc imports (`kill`, `ptrace`, `prctl`, etc.).

## Evidence

### Ghidra instruction count

From `analysis/evidence/libanogs/anogs_snap.txt` (`SVC TOTAL` section):

```
SVC TOTAL: 2
SVC LINES (first 30 of 2):
  00071ef6   svc 0xd3                     svc  [in ?]
  00074c7a   svc 0xda                     svc  [in ?]
```

Both addresses fall in `.text` (`.text` Ghidra range `0x000e55e0-0x003a8a63`) but were not assigned to a function by analysis. The SVC immediate values `0xd3` (211) and `0xda` (218) are ARM Linux syscall numbers; on ARM EABI `0xd3` is `set_robust_list`-class and `0xda` is `getcpu`-class in the generic table, which does not match an obvious detection action. They may be dead code or data interpreted as instructions; no runtime proof of either is offered.

### Raw scan (candidate only)

`tools/svc_scan2.py` output header:

```
libanogs.so text Thumb SVC halfwords: 135 ARM SVC words: 2
libanort.so  text Thumb SVC halfwords: 111 ARM SVC words: 53
```

For `libanogs.so`, first candidates include `0x0e04e2 imm=0x00`, `0x0f083c imm=0x00`, `0x0f5138 imm=0x00`, `0x0fa230 imm=0x8c`, `0x0fa234 imm=0x4e`. They cluster in `.rodata`-adjacent literal pools and are not accompanied by syscall setup code. Do not cite 135 as a syscall count.

### libc `syscall()` call sites

`libanogs.so` imports `syscall` and has 9 call instructions in 5 functions (from `analysis/evidence/libanogs/anogs_snap.txt`):

```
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

`FUN_002cdd78` carries four of the eight real call sites. `FUN_002cdd78` also shows `dlopen`/`dlsym` and `dladdr` calls in the same function family, so it looks like a runtime resolver/loader path rather than a dedicated syscall bank. The syscall numbers passed to these calls were not recovered; they are runtime values in flattened code.

### Wrappers around kill and memory protection

The kill path is not implemented via inline SVC at all in this build:

- `FUN_000ebc9c` calls `kill` through PLT `0x003a8b30` at `0x000ec146`.
- `FUN_0016be28` has two `kill` calls (`0x0016be4c`, `0x0016be70`) and a `ptrace` call (`0x0016be68`).
- `FUN_0036d354` is a thunk ending in `bx r12` at `0x003a8956`; Ghidra resolved the target to `kill`.

`mprotect` is called 21 times, `mmap` 10 times, `cacheflush` 14 times. These are normal libc imports, not an inline syscall table.

## Why this matters for the PC delta

Lixense's OB54 analysis proved a dynamic 32-stub raw SVC bank (`sub_381A40`..`sub_382410`, table `off_3A08D4`, master `sub_35D858`). In this PC-emulator build:

- the `.text` is identical to the stale local copy, so this is not a fresh compile artifact of the same source;
- the export count and string table are the same shape;
- but Ghidra finds 2 SVC instructions, not 114/32, and the syscall path is `syscall()` libc import.

Two possible explanations remain open: (a) the build uses libc syscalls instead of the dynamic bank; (b) the bank exists in a data-encoded form and is materialised at runtime (we found no decoded table in the static project). This repo does not claim the runtime syscall count; it reports the static instruction count.

## What this proves

- Statically disassembled SVC instruction count in `libanogs.so` is 2 (both orphaned in `.text`).
- The raw byte pattern count (135 Thumb / 2 ARM) is not a syscall count.
- Nine `syscall()` libc calls exist in five functions; kill/ptrace are imported libc calls.

## What this does not prove

- The runtime syscall set of `libanogs.so` on the emulator.
- Whether the raw SVC bank is decoded at runtime.
- That the two SVC instructions execute at all.

## Reproduce

```bash
python tools/svc_scan2.py 0xd55e0 0x2c3484 libanogs.so libanort.so
grep -n "SVC TOTAL\|svc \|-> syscall \|-> kill \|-> ptrace " analysis/evidence/libanogs/anogs_snap.txt
```
