# libanogs.so — Init Flow and Boot Sequence

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).
Address convention: Ghidra = ELF VA + `0x10000`.

## What this note proves

`AnoSDKInit` is the boot gate for `libanogs.so`. In this build its control-flow-flattened body reaches two calls on the live path: `FUN_000ed960(param_1)` (Ghidra `0x000ed960`, RVA `0xdd960`), which in turn calls `FUN_000ebc9c` (Ghidra `0x000ebc9c`, RVA `0xdbc9c`) with three arguments, and `FUN_0037570c(state, reason)` (Ghidra `0x0037570c`, RVA `0x36570c`), a generic state/event reporter. `FUN_000ebc9c` is the same obfuscated core-init routine Lixense labels `sub_DBC9C`; it performs initialisation and carries a `kill(getpid(), 9)`-style termination site at Ghidra `0x000ec146`. The boot sequence therefore arms detection and the termination path in the same call chain.

## Worked example — `AnoSDKInit` runs the setup dispatcher and classifies its argument

`AnoSDKInit` is the exported boot entry the game calls; the function sits at Ghidra `0x000f6e04` (RVA `0xe6e04`). Four decompiled lines from `analysis/evidence/libanogs/anogs_exports_decomp.txt` show the boot branch:

```c
if (puStack_3c == (uint *)0xa091a2ca) {
  FUN_000ed960(param_1);
  *puStack_30 = 0x3b40;
  uStack_29 = param_1 < 0x80000000;
```

Line 1 checks whether the flattening state variable `puStack_3c` holds the key `0xa091a2ca` for this real block. Line 2 calls `FUN_000ed960(param_1)`, the setup dispatcher that reaches `FUN_000ebc9c` and the core-init/kill chain. Line 3 writes the fixed value `0x3b40` through `puStack_30`; this is state/flag bookkeeping inside the flattened block. Line 4 sets `uStack_29` to a one-bit classification of `param_1` (whether it is below `0x80000000`), and the later live branch passes that value to `FUN_0037570c(uStack_29, 0)` as the first event argument. In plain terms: the flattened boot gate runs the setup chain, records a constant state value, and prepares a boolean for the state reporter.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Boot gate calls the setup chain | `AnoSDKInit` reaches `FUN_000ed960`, which reaches the core-init routine. | `AnoSDKInit` Ghidra `0x000f6e04`, RVA `0xe6e04`; `FUN_000ed960` Ghidra `0x000ed960`, RVA `0xdd960`; `FUN_000ebc9c` Ghidra `0x000ebc9c`, RVA `0xdbc9c`. |
| Core init carries a kill call | The core-init routine reached from the boot gate contains a libc `kill` call site. | `analysis/evidence/libanogs/anogs_snap.txt`: `000ec146 blx 0x003a8b30 -> kill [in FUN_000ebc9c@000ebc9c]`. |
| Boot gate reports state | `AnoSDKInit` also calls the generic state/event reporter and passes a classified argument. | `FUN_0037570c(state, code)` at Ghidra `0x0037570c`, RVA `0x36570c`; call from `AnoSDKInit` and many string consumers. |
| Core init has two notable branches | One branch calls a non-returning helper and another calls a core-init companion. | `FUN_001c133c()` annotated non-returning; `FUN_000ebc2c()`; both in `FUN_000ebc9c`. |
| Init array has 67 entries | The module constructor array matches Lixense's 67-constructor count by size. | `.init_array` `0x10c` bytes = 67 4-byte entries. |
| JNI bridge is separate from boot | `JNI_OnLoad` is exported separately from the game-called `AnoSDKInit` path. | `JNI_OnLoad` Ghidra `0x000fee94`; static order constructor array -> `JNI_OnLoad` -> game-called `AnoSDKInit`. |

### Evidence — `FUN_000ed960` to `FUN_000ebc9c`

`FUN_000ed960` at Ghidra `0x000ed960` (RVA `0xdd960`) is another flattened dispatcher. The call site to `FUN_000ebc9c` appears in its decompile:

```text
/* analysis/evidence/libanogs/anogs_exports_decomp.txt, FUN_000ed960 */
FUN_000ebc9c(puStack_60,uVar2,iVar1);
```

`FUN_000ebc9c` (Ghidra `0x000ebc9c`, RVA `0xdbc9c`) is included in the cleaned decompilation at `analysis/evidence/libanogs/key_clean.txt` and carries the termination call. The relevant instruction from `analysis/evidence/libanogs/anogs_snap.txt` is the `000ec146 blx 0x003a8b30 -> kill` line inside `FUN_000ebc9c@000ebc9c`. The same function also calls `FUN_001c133c()` on one flattened branch, which Ghidra annotates as a non-returning call, and `FUN_000ebc2c()` on another. This matches Lixense's note that `AnoSDKInit` arms the `sub_DBC9C` core and that neutering `AnoSDKInit` deadlocks the Free Fire resource-download handshake — I did not re-run that runtime experiment, but the static call chain is present.

### Evidence — `FUN_0037570c` state/event reporter

Ghidra `0x0037570c` (RVA `0x36570c`) is called from many sites in the string-consuming functions. Examples from `analysis/evidence/libanogs/anogs_snap.txt` and decompiles:

```text
AnoSDKInit:            FUN_0037570c(uStack_29, 0)
AnoSDKGetReportData:   FUN_0037570c(1, 4)
AnoSDKOnRecvSignature: FUN_0037570c(bStack_29 - (-10 < param_2) & 1, 0xffffffb8)
```

The second argument values I observed include `0`, `1`, `2`, `3`, `4`, `5`, `6`, `0x10`, `0x58`, `0x1a`, `0xffffffb8`, and `0xffffffee`. These read as state/event codes, not user input. I did not recover the exact mapping of codes to states.

### Evidence — module init arrays and `JNI_OnLoad`

`libanogs.so` has a `.init_array` of `0x10c` bytes (67 4-byte entries, matching Lixense's count of 67 init constructors). `JNI_OnLoad` is exported at Ghidra `0x000fee94` and returns through `FUN_001bb...` helpers. I did not observe the runtime order between constructors, `JNI_OnLoad`, and `AnoSDKInit` on device; the static order is constructor array -> `JNI_OnLoad` -> game-called `AnoSDKInit`.

## What this note does not prove

- Runtime return values or the number of init calls on this PC-emulator build.
- Whether `AnoSDKInitEx` takes the same path; I did not decompile it to completion in this pass (export size 2036, RVA `0xe70b9`).
- The mapping of `FUN_0037570c` event codes.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000f6e04 000ed960 000ebc9c 0037570c
grep -n "FUN_000ebc9c\|FUN_0037570c" analysis/evidence/libanogs/anogs_exports_decomp.txt
```
