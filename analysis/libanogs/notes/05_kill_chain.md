# libanogs.so — Kill Chain and Termination Paths

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## What this note proves

`libanogs.so` contains three termination tiers: direct libc `kill()` with 5 call sites including a PLT entry and three distinct functions carrying real call sites; process control and anti-debug with 19 `ptrace` call sites, `fork`, `exec`-family imports, `_exit` and `exit`, and a large `abort` population (359 call instructions); and telemetry reporting through the TDM/COREREPORT path (`FUN_003753d4`, `FUN_000f3fec`, `FUN_0025bc4c`) that formats violation reasons for the remote side. The death path is reachable from the boot chain: `AnoSDKInit` -> `FUN_000ed960` -> `FUN_000ebc9c`, where the `kill` call site at Ghidra `0x000ec146` lives.

## Worked example — `FUN_000ebc9c` calls `getpid()` and then `kill(pid, 9)` inside the boot chain

`FUN_000ebc9c` is the flattened core-init routine reached from `AnoSDKInit` through `FUN_000ed960`. Four decompiled lines from `analysis/evidence/libanogs/key_clean.txt` show the termination branch:

```c
if (uStack_44 == 0x44d2cdfb) {
  __pid = getpid();
  kill(__pid,9);
  uStack_48 = 0x22bd4789;
```

Line 1 checks whether the flattening state variable `uStack_44` equals the key `0x44d2cdfb`, selecting the real termination block. Line 2 calls `getpid()` and stores the current process ID in `__pid`. Line 3 calls `kill(__pid, 9)`, sending signal 9 (`SIGKILL`) to the process itself. Line 4 writes the next flattening state key, `0x22bd4789`, for the block after the call. In plain terms: when the core-init state machine reaches this branch, it asks for its own process ID and issues an immediate self-kill. The call site in the instruction listing is `000ec146 blx 0x003a8b30 -> kill` inside `FUN_000ebc9c@000ebc9c`.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Direct `kill` is called from three real functions | The library has a small, real self-termination surface, not just an imported symbol. | `FUN_000ebc9c` at `0x000ec146`; `FUN_0016be28` at `0x0016be4c` and `0x0016be70`; thunk `FUN_0036d354` at `0x003a8956`; PLT `kill@0x003a8b30`. |
| A kill call sits inside the boot chain | The core-init routine reached from `AnoSDKInit` contains the self-kill branch. | `AnoSDKInit` -> `FUN_000ed960` -> `FUN_000ebc9c`; kill at Ghidra `0x000ec146`. |
| `FUN_0016be28` bundles kill and ptrace | A second kill-bearing function also calls `ptrace` and sits near a fork path. | Kill calls `0x0016be4c`, `0x0016be70`; `ptrace` at `0x0016be68`; `FUN_0016b688` calls `fork` at `0x0016b6ca` and `_exit` at `0x0016b6ea`. |
| `abort` is common, not a kill switch per site | The 359 `abort` call lines look like assertions and unwind code rather than independent termination triggers. | `anogs_snap.txt` `CALL TARGETS`; 358 call instructions in the top-target table. |
| `ptrace` is spread across 11 functions | The anti-debug surface is real and repeated rather than a single wrapper. | 19 call lines across 11 distinct functions; PLT `ptrace@0x003a8f60`; table below. |
| Reporter functions format the reason strings | Violation reasons are turned into report payloads by flattened helpers. | `FUN_0025bc4c`, `FUN_003753d4`, `FUN_000f3fec`, and helpers listed below. |

### Evidence — `kill` call sites

From `analysis/evidence/libanogs/anogs_snap.txt` (`-> kill` call lines):

| Ghidra address | Instruction and target | Function | What it means |
|---|---|---|---|
| `0x000ec146` | `blx 0x003a8b30 -> kill` | `FUN_000ebc9c` | Self-kill inside the core-init/convention chain reached from `AnoSDKInit`. |
| `0x0016be4c` | `blx 0x003a8b30 -> kill` | `FUN_0016be28` | First kill call in the second kill-bearing function. |
| `0x0016be70` | `blx 0x003a8b30 -> kill` | `FUN_0016be28` | Second kill call in the same function. |
| `0x003a8956` | `bx r12 -> kill` | `FUN_0036d354` | Thunk-like indirect branch that Ghidra resolves to `kill`. |
| `0x003a8b38` | `ldr pc,[r12,#0xf84]! -> kill` | `kill@0x003a8b30` | PLT stub for the imported libc `kill`. |

`FUN_0016be28` has two `kill` call sites and also contains a `ptrace` call (`0x0016be68`) and a `fork` path nearby (`FUN_0016b688` calls `fork` at `0x0016b6ca` and `_exit` at `0x0016b6ea`). `FUN_0036d354` is a thunk-like function whose body is `bx r12`; Ghidra resolved the indirect target to `kill`.

### Evidence — `abort` and `exit` population

`abort` appears 359 times in the call-line table, with 358 call instructions in the top-target table. `exit` has 2 call sites (`FUN_00366618` at `0x0036662e`); `_exit` has 2 (`FUN_0016b688` at `0x0016b6ea`). This is consistent with large amounts of C++ exception/unwind and assertion code in the library, not 359 independent kill switches; I do not claim that each `abort` site is a detection-triggered termination.

### Evidence — `ptrace` / anti-debug surface

`ptrace` has 19 call lines across 11 distinct functions:

| Ghidra call address(es) | Function | Role in the surface |
|---|---|---|
| `0x0016b972`, `0x0016ba12`, `0x0016bac8` | `caseD_a@0x0016b95c` | Three tracing calls in one flattened function. |
| `0x0016bd68` | `FUN_0016b7d0` | Tracing call beside the kill-bearing family. |
| `0x0016bd96` | `FUN_0016bd80` | Single tracing call. |
| `0x0016be68` | `FUN_0016be28` | Tracing call in the same function that has two kill sites. |
| `0x001700fa` | `FUN_001700dc` | Single tracing call. |
| `0x00170172` | `FUN_00170142` | Single tracing call. |
| `0x0017046c`, `0x001704ae` | `caseD_170258@0x00170258` | Two tracing calls in one function. |
| `0x0017063a`, `0x00170758`, `0x00170772` | `FUN_001705f0` | Three tracing calls in one function. |
| `0x0017189c`, `0x00171912` | `FUN_00171878` | Two tracing calls in one function. |
| `0x00171aec` | `FUN_00171acc` | Single tracing call. |
| `0x00171b4c` | `FUN_00171b0a` | Single tracing call. |
| `0x003a8962`, `0x003a8f68` | thunk / PLT | Indirect and PLT entries for the import. |

The `ptrace` PLT entry is at Ghidra `0x003a8f60`. I did not trace the `ptrace` request values and arguments dynamically; static presence of the import and multiple call sites is proven, not the exact request sequence.

### Evidence — process-control imports and call counts

From the `CALL TARGETS` section of `analysis/evidence/libanogs/anogs_snap.txt`:

| Import | Call instructions | Meaning |
|---|---:|---|
| `kill` | 5 | Includes PLT; direct termination. |
| `ptrace` | 19 | Anti-debug/tracing surface. |
| `fork` | 2 | Includes PLT; child-process path. |
| `_exit` | 2 | `FUN_0016b688` child exit. |
| `exit` | 2 | `FUN_00366618` process exit. |
| `abort` | 359 | Assertions and unwind code. |
| `syscall` | 9 | See `07_svc_bank.md`. |
| `prctl` | 12 | Process attributes. |
| `getpid` | 28 | Self-kill and identity. |
| `gettid` | 8 | Thread identity. |
| `mprotect` | 21 | Memory protections. |
| `mmap` | 10 | Mappings. |
| `dlopen` / `dlsym` / `dladdr` | 35 / 52 / 12 | Runtime resolution. |
| `pthread_create` | 7 | Worker threads. |
| `fopen` / `fread` | 20 / 9 | File reads. |
| `opendir` / `readdir` / `readlink` | 5 / 5 / 3 | Filesystem inspection. |
| `socket` / `connect` | 4 / 1 | Networking. |
| `popen` | 2 | `FUN_0015d2e4`. |
| `openlog` | 2 | `FUN_00392950`. |

### Evidence — reporter functions

- `FUN_0025bc4c` (Ghidra `0x0025bc4c`) cites all MS/MRPCS reason strings and routes them through `FUN_0025b8fc`. Examples from `analysis/evidence/libanogs/strfuncs_clean.txt`: `inline_hook_opcode_dismatch @ 0x0025c378`, `mrpcs_data_crc_error @ 0x0025be74`, `ms_rule_exe_fail @ 0x0025cca4`, `ms_scan_start @ 0x0025c588`.
- `FUN_003753d4` (Ghidra `0x003753d4`) builds `tdm_report` and `COREREPORT` using `FUN_0014417c`, `FUN_0038cbf0(0xc2ee)`, `FUN_00375824`, `FUN_0035eedc`, and `FUN_003a4094(0x10)`.
- `FUN_000f3fec` (Ghidra `0x000f3fec`) cites `ReportComplaint @ 0x000f4656` and assembles a formatted complaint payload.
- `FUN_0038c1e0`, `FUN_0038c15c`, and `FUN_0038c308` are small formatting helpers; `FUN_0038c308` cites `status_info->game_status_:%d` and `status_info->size_:%d`.

### Evidence — boot-chain placement

The call graph is:

```text
AnoSDKInit (Ghidra 0x000f6e04, RVA 0xe6e04)
  -> FUN_000ed960 (Ghidra 0x000ed960, RVA 0xdd960)
       -> FUN_000ebc9c (Ghidra 0x000ebc9c, RVA 0xdbc9c)   [kill @ Ghidra 0x000ec146]
  -> FUN_0037570c (Ghidra 0x0037570c, RVA 0x36570c)       [state/event reporter]
```

## What this note does not prove

- That any specific runtime event reaches each kill site, or what condition gates each branch.
- The exact arguments to every `kill` call (the immediate `kill(pid, 9)` form cited by Lixense is consistent with the imports and call shape, but Ghidra did not recover constant arguments through the flattening at every site).
- Server-side ban logic: the client formats reports and the decision is remote.

## Reproduce

```bash
grep -n -- "-> kill \|-> ptrace \|-> fork \|-> syscall " analysis/evidence/libanogs/anogs_snap.txt
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000ebc9c 000ed960 000f6e04
```
