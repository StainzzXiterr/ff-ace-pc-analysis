# libanogs.so — Exported API Surface

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`, size 3,973,352).
Address convention: Ghidra address = ELF virtual address + `0x10000` (executable segment is mapped at `0x10000` in Ghidra). RVA is the value in `.dynsym`.

## Summary

The current `libanogs.so` exports 21 defined dynamic symbols: 20 `AnoSDK*` entry points plus `JNI_OnLoad`. This is the same export count as Lixense's OB54 build. The surface splits into boot/configuration (`AnoSDKInit`, `AnoSDKInitEx`, `AnoSDKSetUserInfo*`, `AnoSDKRegistInfoListener`), lifecycle (`AnoSDKOnPause`, `AnoSDKOnResume`, `AnoSDKFree`), reporting (`AnoSDKGetReportData*`, `AnoSDKDelReportData*`), input/auth (`AnoSDKOnRecvData`, `AnoSDKOnRecvSignature`, `AnoSDKIoctl`, `AnoSDKIoctlOld`), and miscellaneous (`AnoSDKForExport`).

## Evidence — ELF dynamic exports (21)

From `analysis/evidence/libanogs/anogs_dynsym.txt` (parsed from `.dynsym`, stripped ELF):

| # | Symbol | RVA | Size | Notes |
|---|---|---|---|---|
| 1 | `AnoSDKInit` | `0xe6e05` | 692 | Boot entry; see `02_init_flow.md` |
| 2 | `AnoSDKInitEx` | `0xe70b9` | 2036 | Extended boot entry |
| 3 | `AnoSDKSetUserInfo` | `0xe78ad` | 812 | User identity intake |
| 4 | `AnoSDKSetUserInfoWithLicense` | `0xe7bd9` | 1892 | User info plus license blob |
| 5 | `AnoSDKOnPause` | `0xe833d` | 696 | Lifecycle |
| 6 | `AnoSDKOnResume` | `0xe85f5` | 1366 | Lifecycle |
| 7 | `AnoSDKGetReportData` | `0xe8b4b` | 2262 | Report buffer export |
| 8 | `AnoSDKDelReportData` | `0xe9421` | 2082 | Report buffer release |
| 9 | `AnoSDKOnRecvData` | `0xe9c43` | 796 | Server/control data intake |
| 10 | `AnoSDKIoctlOld` | `0xe9f5f` | 2534 | Legacy ioctl path |
| 11 | `AnoSDKIoctl` | `0xea945` | 2010 | Current ioctl path |
| 12 | `AnoSDKFree` | `0xeb11f` | 1830 | Teardown |
| 13 | `AnoSDKGetReportData2` | `0xeb845` | 70 | Thin report variant |
| 14 | `AnoSDKGetReportData3` | `0xeb88b` | 70 | Thin report variant |
| 15 | `AnoSDKDelReportData3` | `0xeb8d1` | 1812 | Release |
| 16 | `AnoSDKGetReportData4` | `0xebfe5` | 670 | Report variant |
| 17 | `AnoSDKDelReportData4` | `0xec283` | 1812 | Release |
| 18 | `AnoSDKOnRecvSignature` | `0xec997` | 682 | Signature intake; see `04_detection_targets.md` |
| 19 | `AnoSDKRegistInfoListener` | `0xecc41` | 780 | Callback registration |
| 20 | `AnoSDKForExport` | `0xecf4d` | 70 | Thin export |
| 21 | `JNI_OnLoad` | `0xeee95` | 364 | Java bridge registration |

## Ghidra decompile excerpts

`AnoSDKGetReportData` at Ghidra `0x000f8b4a` (RVA `0xe8b4a`) is control-flow flattened; the live branches call `FUN_0037570c(1,4)` and `FUN_000e6ac0()`, then return the latter's value. The flattened state variable `iStack_5c` takes constants such as `0x6ba4f2d`, `-0x203554ae` and `0x3a702cf2`; arithmetic identity checks are used as opaque predicates.

```c
/* Ghidra: analysis/evidence/libanogs/anogs_exports_decomp.txt */
FUNCTION G=000f8b4a RVA=0xe8b4a AnoSDKGetReportData
  ...
  if (iStack_5c == 0x6ba4f2d) {
    FUN_0037570c(1,4);
    ...
  }
  ...
  if (iStack_5c == -0x6fdff5ef) {
    uStack_2c = FUN_000e6ac0();
    ...
  }
```

`AnoSDKOnRecvSignature` at Ghidra `0x000fc996` (RVA `0xec996`) is a wrapper over `FUN_000f0d0c` and returns the result minus `0x785b`:

```c
int AnoSDKOnRecvSignature
              (undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)
  ...
  iVar3 = FUN_000f0d0c(local_58,uStack_54,uStack_50,uStack_4c);
  return iVar3 + -0x785b;
```

`JNI_OnLoad` at Ghidra `0x000fee94` retrieves `JNIEnv*` through `(*env)->GetEnv`-style vtable calls, resolves class/method lookups through helper thunks (`FUN_001bb09c`, `FUN_001bb238`, `FUN_001bb910`, `FUN_001bb95c`, `FUN_001bbabc`), and calls `FUN_001011b0()` before invoking the original load path. The plaintext Java-package fragment `com.ace.gamesafe4` is present in `.rodata` (`libanogs_strings.tsv`, VA `0x660d6`) and `JNI_OnLoad` exists as a plaintext symbol name at `0x64bbe`.

## What this proves

- The exported boundary is intact and matches the mobile build's 21-symbol shape.
- Report extraction and signature intake are explicit exported functions, not hidden internals.
- The boot path (`AnoSDKInit`) is the single documented entry that arms the rest of the library (`02_init_flow.md`).

## What this does not prove

- Which of the 20 `AnoSDK*` exports the PC emulator build's Java layer actually calls, or in what order. That needs a runtime log (`AnoSDKInit` entry/exit), which was not captured.
- The exact `JNINativeMethod` table contents. The registration helper is control-flow flattened and its class/method strings are resolved at runtime.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000fee94 000f8b4a 000fc996
```
