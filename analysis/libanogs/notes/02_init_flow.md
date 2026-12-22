# libanogs.so — Init Flow and Boot Sequence

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).
Address convention: Ghidra = ELF VA + `0x10000`.

## Summary

`AnoSDKInit` is the boot gate. In this build its control-flow-flattened body reaches two calls on the live path:

1. `FUN_000ed960(param_1)` (RVA `0xdd960`), which in turn calls `FUN_000ebc9c` (RVA `0xdbc9c`) with three arguments.
2. `FUN_0037570c(state, reason)` (RVA `0x36570c`), a generic state/event reporter.

`FUN_000ebc9c` is the same obfuscated core-init routine Lixense labels `sub_DBC9C`; it performs initialisation and carries a `kill(getpid(), 9)`-style termination site at Ghidra `0x000ec146`. `FUN_000ebc9c` is also reached from `FUN_000ed960` (`0x000ed960` decompile line containing `FUN_000ebc9c(puStack_60,uVar2,iVar1)`). The boot sequence therefore arms detection and the termination path in the same call chain.

## Evidence

### AnoSDKInit (Ghidra `0x000f6e04`, RVA `0xe6e04`)

Decompiled excerpt (`analysis/evidence/libanogs/anogs_exports_decomp.txt`):

```c
if (puStack_3c == (uint *)0xa091a2ca) {
  FUN_000ed960(param_1);
  *puStack_30 = 0x3b40;
  uStack_29 = param_1 < 0x80000000;
  puStack_3c = (uint *)0xa6205f47;
  ...
}
if (bVar5) {
  FUN_0037570c(uStack_29,0);
  ...
}
```

The function returns a pointer-shaped value (`puStack_34` / `0xbed798bb`) rather than a plain int; the flattening makes the exact success sentinel unclear without dynamic confirmation.

### FUN_000ed960 -> FUN_000ebc9c

`FUN_000ed960` at Ghidra `0x000ed960` (RVA `0xdd960`) is another flattened dispatcher. The call site to `FUN_000ebc9c` appears in its decompile:

```
/* analysis/evidence/libanogs/anogs_exports_decomp.txt, FUN_000ed960 */
FUN_000ebc9c(puStack_60,uVar2,iVar1);
```

`FUN_000ebc9c` (Ghidra `0x000ebc9c`, RVA `0xdbc9c`) is included in the cleaned decompilation at `analysis/evidence/libanogs/key_clean.txt` and carries the termination call. Relevant lines from `analysis/evidence/libanogs/anogs_snap.txt`:

```
000ec146   blx 0x003a8b30   -> kill   [in FUN_000ebc9c@000ebc9c]
```

The same function also calls `FUN_001c133c()` on one flattened branch, which is annotated by Ghidra as a non-returning call, and `FUN_000ebc2c()` on another. This matches Lixense's note that `AnoSDKInit` arms the `sub_DBC9C` core and that neutering `AnoSDKInit` deadlocks the Free Fire resource-download handshake — we did not re-run that runtime experiment, but the static call chain is present.

### FUN_0037570c — state/event reporter

Ghidra `0x0037570c` (RVA `0x36570c`) is called from many sites in the string-consuming functions. Examples from `analysis/evidence/libanogs/anogs_snap.txt` and decompiles:

```
AnoSDKInit:        FUN_0037570c(uStack_29, 0)
AnoSDKGetReportData: FUN_0037570c(1, 4)
AnoSDKOnRecvSignature: FUN_0037570c(bStack_29 - (-10 < param_2) & 1, 0xffffffb8)
```

The second argument values observed include `0`, `1`, `2`, `3`, `4`, `5`, `6`, `0x10`, `0x58`, `0x1a`, `0xffffffb8`, `0xffffffee`. These read as state/event codes, not user input. The exact mapping of codes to states was not recovered.

### Module init arrays and JNI_OnLoad

`libanogs.so` has a `.init_array` of `0x10c` bytes (67 4-byte entries, matching Lixense's count of 67 init constructors). `JNI_OnLoad` is exported at Ghidra `0x000fee94` and returns through `FUN_001bb...` helpers. The runtime order between constructors, `JNI_OnLoad`, and `AnoSDKInit` was not observed on device; the static order is constructor array -> `JNI_OnLoad` -> game-called `AnoSDKInit`.

## What this proves

- Static boot chain: `AnoSDKInit` -> `FUN_000ed960` -> `FUN_000ebc9c` (with kill site) and `AnoSDKInit` -> `FUN_0037570c`.
- The init core is heavily control-flow flattened (dozens of state constants, opaque arithmetic predicates).
- A termination call is inside the boot chain, not only in a later watchdog.

## What this does not prove

- Runtime return values or the number of init calls on this PC-emulator build.
- Whether `AnoSDKInitEx` takes the same path; it was not decompiled to completion in this pass (export size 2036, RVA `0xe70b9`).
- The mapping of `FUN_0037570c` event codes.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000f6e04 000ed960 000ebc9c 0037570c
grep -n "FUN_000ebc9c\|FUN_0037570c" analysis/evidence/libanogs/anogs_exports_decomp.txt
```
