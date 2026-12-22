# libanogs.so — Kill Chain and Termination Paths

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## Summary

`libanogs.so` contains three termination tiers:

1. **Direct libc `kill()`** — 5 `kill` call sites including a PLT entry; three distinct functions carry real call sites.
2. **Process control / anti-debug** — 19 `ptrace` call sites, plus `fork`, `exec`-family imports, `_exit` and `exit`, and a very large `abort` population (359 call instructions).
3. **Telemetry reporting** — the TDM/COREREPORT path (`FUN_003753d4`, `FUN_000f3fec`, `FUN_0025bc4c`) that formats violation reasons for the remote side.

The death path is reachable from the boot chain: `AnoSDKInit` -> `FUN_000ed960` -> `FUN_000ebc9c`, where the `kill` call site at Ghidra `0x000ec146` lives.

## Evidence

### kill sites

From `analysis/evidence/libanogs/anogs_snap.txt` (`-> kill` call lines):

```
000ec146   blx 0x003a8b30   -> kill   [in FUN_000ebc9c@000ebc9c]
0016be4c   blx 0x003a8b30   -> kill   [in FUN_0016be28@0016be28]
0016be70   blx 0x003a8b30   -> kill   [in FUN_0016be28@0016be28]
003a8956   bx r12           -> kill   [in FUN_0036d354@0036d354]
003a8b38   ldr pc,[r12,#0xf84]!       -> kill   [in kill@003a8b30]
```

`FUN_000ebc9c` is the flattened core-init function reached from `AnoSDKInit` (see `02_init_flow.md`). `FUN_0016be28` has two `kill` call sites and also contains a `ptrace` call (`0x0016be68`) and a `fork` path nearby (`FUN_0016b688` calls `fork` at `0x0016b6ca` and `_exit` at `0x0016b6ea`). `FUN_0036d354` is a thunk-like function whose body is `bx r12`; Ghidra resolved the indirect target to `kill`.

### abort / exit population

`abort` appears 359 times in the call-line table, with 358 call instructions in the top-target table. `exit` has 2 call sites (`FUN_00366618` at `0x0036662e`); `_exit` has 2 (`FUN_0016b688` at `0x0016b6ea`). This is consistent with large amounts of C++ exception/unwind and assertion code in the library, not 359 independent kill switches; no claim is made that each `abort` site is a detection-triggered termination.

### ptrace / anti-debug surface

`ptrace` has 19 call lines across 11 distinct functions:

```
0016b972, 0016ba12, 0016bac8       caseD_a@0016b95c
0016bd68                           FUN_0016b7d0
0016bd96                           FUN_0016bd80
0016be68                           FUN_0016be28
001700fa                           FUN_001700dc
00170172                           FUN_00170142
0017046c, 001704ae                 caseD_170258@00170258
0017063a, 00170758, 00170772       FUN_001705f0
0017189c, 00171912                 FUN_00171878
00171aec                           FUN_00171acc
00171b4c                           FUN_00171b0a
003a8962 / 003a8f68                thunk / PLT
```

The `ptrace` PLT entry is at Ghidra `0x003a8f60`. The `ptrace` request values and arguments were not traced dynamically; static presence of the import and multiple call sites is proven, not the exact request sequence.

### Process control imports and call counts

From the `CALL TARGETS` section of `analysis/evidence/libanogs/anogs_snap.txt`:

| Import | Call instructions | Notes |
|---|---:|---|
| `kill` | 5 | includes PLT |
| `ptrace` | 19 | anti-debug |
| `fork` | 2 | includes PLT |
| `_exit` | 2 | `FUN_0016b688` |
| `exit` | 2 | `FUN_00366618` |
| `abort` | 359 | assertions/unwind |
| `syscall` | 9 | see `07_svc_bank.md` |
| `prctl` | 12 | process attributes |
| `getpid` | 28 | self-kill / identity |
| `gettid` | 8 | thread identity |
| `mprotect` | 21 | memory protections |
| `mmap` | 10 | mappings |
| `dlopen` / `dlsym` / `dladdr` | 35 / 52 / 12 | runtime resolution |
| `pthread_create` | 7 | workers |
| `fopen` / `fread` | 20 / 9 | file reads |
| `opendir` / `readdir` / `readlink` | 5 / 5 / 3 | filesystem inspection |
| `socket` / `connect` | 4 / 1 | networking |
| `popen` | 2 | `FUN_0015d2e4` |
| `openlog` | 2 | `FUN_00392950` |

### Reporter functions

- `FUN_0025bc4c` (Ghidra `0x0025bc4c`) cites all MS/MRPCS reason strings and routes them through `FUN_0025b8fc`. Examples from `analysis/evidence/libanogs/strfuncs_clean.txt`: `inline_hook_opcode_dismatch @ 0025c378`, `mrpcs_data_crc_error @ 0025be74`, `ms_rule_exe_fail @ 0025cca4`, `ms_scan_start @ 0025c588`.
- `FUN_003753d4` (Ghidra `0x003753d4`) builds `tdm_report` / `COREREPORT` using `FUN_0014417c`, `FUN_0038cbf0(0xc2ee)`, `FUN_00375824`, `FUN_0035eedc`, and `FUN_003a4094(0x10)`.
- `FUN_000f3fec` (Ghidra `0x000f3fec`) cites `ReportComplaint @ 000f4656` and assembles a formatted complaint payload.
- `FUN_0038c1e0`, `FUN_0038c15c`, `FUN_0038c308` are small formatting helpers; `FUN_0038c308` cites `status_info->game_status_:%d` and `status_info->size_:%d`.

### Boot-chain placement

The call graph is:

```
AnoSDKInit (RVA 0xe6e04)
  -> FUN_000ed960 (RVA 0xdd960)
       -> FUN_000ebc9c (RVA 0xdbc9c)   [kill @ Ghidra 0x000ec146]
  -> FUN_0037570c (RVA 0x36570c)       [state/event reporter]
```

## What this proves

- A `kill` call is inside the core-init routine reached from `AnoSDKInit`.
- The library imports and calls `ptrace` from 11+ functions, and imports `fork`, `exit`, `_exit`, `prctl`, `popen`, `openlog`, and `syscall`.
- The reason/telemetry strings and their central dispatcher are present and flattened.

## What this does not prove

- That any specific runtime event reaches each kill site, or what condition gates each branch.
- The exact arguments to every `kill` call (the immediate `kill(pid, 9)` form cited by Lixense is consistent with the imports and call shape, but Ghidra did not recover constant arguments through the flattening at every site).
- Server-side ban logic: the client formats reports; the decision is remote.

## Reproduce

```bash
grep -n -- "-> kill \|-> ptrace \|-> fork \|-> syscall " analysis/evidence/libanogs/anogs_snap.txt
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000ebc9c 000ed960 000f6e04
```
