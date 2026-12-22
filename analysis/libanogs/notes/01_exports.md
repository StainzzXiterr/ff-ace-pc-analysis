# libanogs.so — Exported API Surface

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`, size 3,973,352).
Address convention: Ghidra address = ELF virtual address + `0x10000` (the executable segment is mapped at `0x10000` in my Ghidra project). RVA is the value in `.dynsym`.

## What this note proves

The shipped `libanogs.so` exports 21 defined dynamic symbols: 20 `AnoSDK*` entry points plus `JNI_OnLoad`. That is the same export count as Lixense's OB54 build. The surface splits into boot/configuration (`AnoSDKInit`, `AnoSDKInitEx`, `AnoSDKSetUserInfo*`, `AnoSDKRegistInfoListener`), lifecycle (`AnoSDKOnPause`, `AnoSDKOnResume`, `AnoSDKFree`), reporting (`AnoSDKGetReportData*`, `AnoSDKDelReportData*`), input/auth (`AnoSDKOnRecvData`, `AnoSDKOnRecvSignature`, `AnoSDKIoctl`, `AnoSDKIoctlOld`), and miscellaneous (`AnoSDKForExport`). The export table is intact, and report extraction and signature intake are explicit exported functions rather than hidden internals.

## Worked example — `AnoSDKGetReportData` returns the report buffer through a flattened branch

`AnoSDKGetReportData` is the export the game calls to obtain a report buffer; it sits at Ghidra `0x000f8b4a` (RVA `0xe8b4a`). Its body is control-flow flattened, so the live branch is hidden behind a state comparison. Four decompiled lines from `analysis/evidence/libanogs/anogs_exports_decomp.txt`:

```c
if (iStack_5c == 0x6ba4f2d) {
  FUN_0037570c(1,4);
  ...
}
```

Line 1 tests whether the flattening state variable `iStack_5c` equals the key `0x6ba4f2d`, which is how the decompiler represents a real control-flow edge. Line 2 calls the state/event reporter `FUN_0037570c(1,4)` on that edge. Line 3 is the omitted body of that branch in the excerpt. Line 4 closes the branch. In plain English: when the flattened state machine reaches the report-extraction state, it records state event `(1, 4)`; the other live branch calls `FUN_000e6ac0()` and returns its value. The flattened state variable also takes constants such as `-0x203554ae` and `0x3a702cf2`, and the arithmetic identity checks around it are opaque predicates rather than business logic.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| 21 defined dynamic exports | The export boundary keeps the same 21-symbol shape as the mobile build. | `analysis/evidence/libanogs/anogs_dynsym.txt`; full table below. |
| Boot and configuration exports are present | The boot gate is an explicit export, not an internal constructor. | `AnoSDKInit` RVA `0xe6e05`; `AnoSDKInitEx` RVA `0xe70b9`; see `02_init_flow.md`. |
| Report extraction is exported | The game-facing report API is a named export rather than a hidden callback. | `AnoSDKGetReportData` Ghidra `0x000f8b4a`, RVA `0xe8b4a`; `AnoSDKGetReportData2/3/4` listed below. |
| Signature intake is exported | Certificate/signature bytes enter through a dedicated exported function. | `AnoSDKOnRecvSignature` Ghidra `0x000fc996`, RVA `0xec996`; forwards to `FUN_000f0d0c` and returns the result minus `0x785b`. |
| Java bridge export exists | `JNI_OnLoad` is exported for the Java layer, and a plaintext package fragment is present. | `JNI_OnLoad` Ghidra `0x000fee94`; `com.ace.gamesafe4` at VA `0x660d6`; `JNI_OnLoad` string at `0x64bbe`. |
| Helpers resolve class/method lookups | The JNI bridge goes through helper thunks instead of direct literal lookups. | `FUN_001bb09c`, `FUN_001bb238`, `FUN_001bb910`, `FUN_001bb95c`, `FUN_001bbabc`; calls `FUN_001011b0()` before the original load path. |

### Evidence — ELF dynamic exports (21)

From `analysis/evidence/libanogs/anogs_dynsym.txt` (parsed from `.dynsym`, stripped ELF):

| # | Symbol | RVA | Size | What it does |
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

### Additional decompile context

`AnoSDKOnRecvSignature` at Ghidra `0x000fc996` (RVA `0xec996`) is a thin wrapper over `FUN_000f0d0c`, and the call passes the four arguments through before returning the result offset by `-0x785b`:

```c
int AnoSDKOnRecvSignature
              (undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)
  iVar3 = FUN_000f0d0c(local_58,uStack_54,uStack_50,uStack_4c);
  return iVar3 + -0x785b;
```

`JNI_OnLoad` at Ghidra `0x000fee94` retrieves `JNIEnv*` through `(*env)->GetEnv`-style vtable calls, resolves class/method lookups through helper thunks (`FUN_001bb09c`, `FUN_001bb238`, `FUN_001bb910`, `FUN_001bb95c`, `FUN_001bbabc`), and calls `FUN_001011b0()` before invoking the original load path. The plaintext Java-package fragment `com.ace.gamesafe4` is present in `.rodata` (`libanogs_strings.tsv`, VA `0x660d6`) and `JNI_OnLoad` exists as a plaintext symbol name at `0x64bbe`.

## What this note does not prove

- Which of the 20 `AnoSDK*` exports the PC emulator build's Java layer actually calls, or in what order. That needs a runtime log (`AnoSDKInit` entry/exit), which I did not capture.
- The exact `JNINativeMethod` table contents. The registration helper is control-flow flattened and its class/method strings are resolved at runtime.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000fee94 000f8b4a 000fc996
```
