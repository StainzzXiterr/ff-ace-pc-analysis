# libanogs.so — Detection Targets

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## What this note proves

`libanogs.so` is the reporting and scan-orchestration library. Its plaintext strings expose the fields and reason codes it can send, and its code paths cover APK and certificate metadata (`apk_path`, `apk_path:%s`, `CertMD5`, `TSS_SDK_SIGDATA`, `com.dts.freefireth`), emulator and root telemetry (`|emulator_name=`, `mt2_no_root`, `name=%s|rate=%.2f|is_root=%d`, `debugger=%s`, `debugger:%s`), module text-integrity checks (`inline_hook_opcode_dismatch`, `ms_hook_opcode`, `ms_set_inlie_hook`, `set_inline_hook_error`) with segment CRC routines, report transport (`tdm_report`, `COREREPORT`, `ReportComplaint`, `tdm_dev_info`, `init_info->tss_sdk_send_data_to_svr:%p`, `MRPCS_ANDROID`), and scan protocol state (`ms_scan_start`, `ms_fc_start`, `ms_push_game`, `ms_game_remain`, `ms_game_data_toolong`, `ms_rule_exe_fail`, `wild scan`). The PC emulator build ships the same string table shape as the stale local copy (68 keyword hits in both; the only decompile difference is one extra function with the string `mrpcs_lib`, `FUN_00388ddc`).

## Worked example — the APK-checksum dispatcher reads a type and picks a handler

`FUN_0024267c` is the dispatcher that reads a type field from the caller's structure and sends case 3 to the APK/module checksum routine `FUN_00241b44`. Four decompiled lines from `analysis/evidence/libanogs/key_clean.txt`:

```c
switch(*(undefined4 *)(param_1 + 0x28)) {
case 3:
  FUN_00241b44(param_1,param_2,param_3,0,0);
  break;
```

Line 1 reads the 4-byte selector at offset `0x28` from the structure pointed to by `param_1` and enters the switch. Line 2 labels the branch where the selector equals 3. Line 3 calls `FUN_00241b44` with that structure, two context/output pointers, and two zero flags; that handler maps a module segment and computes a checksum over it. Line 4 closes the case. In plain English: read a job type, choose the matching routine, and for type 3 run the checksum path. `FUN_0024267c` sits at Ghidra `0x0024267c` (RVA `0x23267c`), and `FUN_00241b44` sits at Ghidra `0x00241b44` (RVA `0x231b44`).

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| APK and certificate fields are in plaintext | The exact field names for the APK path and certificate MD5 ship as readable strings. | `apk_path`, `CertMD5` at `0x5f4da`, `TSS_SDK_SIGDATA` at `0x39f100`, `com.dts.freefireth` at `0x65f6e`. |
| Signature intake has a dedicated export | The game passes signature material into the library through an exported wrapper. | `AnoSDKOnRecvSignature` Ghidra `0x000fc996` (RVA `0xec996`) forwards to `FUN_000f0d0c` Ghidra `0x000f0d0c` (RVA `0xe0d0c`). |
| Module segment mapping plus three checksum routines exist | The library can map another module's segment and hash it with one of three routines. | `FUN_0024267c` 21-way switch at Ghidra `0x0024267c`; `FUN_00241b44` at Ghidra `0x00241b44`; helpers `FUN_002143b0`, `FUN_00219a88`, `FUN_0021c998`. |
| Reporting transport is present | The library constructs TDM/COREREPORT/ReportComplaint payloads and names the game callback. | `FUN_003753d4` cites `tdm_report @ 0x00375400` and `COREREPORT @ 0x00375462`; `FUN_000f3fec` cites `ReportComplaint @ 0x000f4656`; callback string at `0x60a90`. |
| Emulator, root, and debugger fields exist | The report schema includes emulator name, root rate, and debugger state strings. | `FUN_000ec804` cites `|emulator_name=` at `0x000ed192`; `mt2_no_root` at `0x60f77`; root format at `0x66283`; debugger strings at `0x5fd99` and `0x60c8c`. |

### Evidence — APK/certificate surface

Strings from `libanogs_strings.tsv`:

| VA | String | Meaning |
|---|---|---|
| `0x5f1ef` | `apk_path:%s` | APK path log format |
| `0x5f278` | `/data/data/%s/files` | App data-directory path format |
| `0x5f4da` | `CertMD5` | Certificate MD5 field |
| `0x5f61c` | `apk_path` | APK path key |
| `0x5fd8d` | `apk_path=%s` | APK path report format |
| `0x5ffbd` | `REPORT` | Report tag |
| `0x6043b` | `ReportComplaint` | Report API string |
| `0x607ce` | `/sdcard/Android/data` | External data path prefix |
| `0x60a90` | `init_info->tss_sdk_send_data_to_svr:%p` | Transport callback log |
| `0x62d05` | `COREREPORT` | Core report channel |
| `0x63984` | `/data/data` | App data path prefix |
| `0x65f6e` | `com.dts.freefireth` | Target package name |
| `0x39f100` | `TSS_SDK_SIGDATA` | Signature data marker in `.data` |

`AnoSDKOnRecvSignature` (Ghidra `0x000fc996`) is an export that forwards four arguments to `FUN_000f0d0c` (Ghidra `0x000f0d0c`, RVA `0xe0d0c`):

```c
int AnoSDKOnRecvSignature
              (undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)
  iVar3 = FUN_000f0d0c(local_58,uStack_54,uStack_50,uStack_4c);
  return iVar3 + -0x785b;
```

`FUN_000f0d0c` is heavily flattened; in its decompiled body it validates non-null/empty inputs (`*param_1 == '\0'`, `param_2 == 0`, `param_3 == 0` branches) and dispatches to `FUN_000e99b0(0x22, ...)` or `FUN_000e99b0(0xffffffe6, ..., 0x31)`. The `TSS_SDK_SIGDATA` symbol name is in `.data` at VA `0x39f100`. I did not prove the full signature-verification algorithm; what I proved is that a dedicated exported signature-intake path exists and is fed through `FUN_000f0d0c`.

### Evidence — module segment mapping and CRC

`FUN_0024267c` (Ghidra `0x0024267c`, RVA `0x23267c`) is a 21-way switch on a type field (`*(int *)(param_1 + 0x28)`) that dispatches to routines including `FUN_00241b44` (Ghidra `0x00241b44`, RVA `0x231b44`), `FUN_00241e44`, `FUN_00241ff4`, `FUN_00242190`, `FUN_0024229c`, `FUN_002422bc`, `FUN_00242500`, `FUN_00242534`, `FUN_0024256c`, `FUN_002425a4`, `FUN_002425dc`, `FUN_00242610`, and `FUN_00242648`, plus repeated cases with flags. `FUN_00241b44` opens and maps the target module segment through `FUN_002564fc` / `FUN_00256374` and computes a checksum over a mapped range using one of `FUN_002143b0`, `FUN_00219a88`, or `FUN_0021c998`. Excerpt (`analysis/evidence/libanogs/key_clean.txt`):

```text
FUNCTION G=00241b44 RVA=0x231b44 FUN_00241b44
  local_33 = FUN_002564fc(uVar1,&local_10,0xffffffff,*(undefined4 *)(param_1 + 0x2c),0);
  local_33 = FUN_00256374(uVar1,&local_10,*(undefined4 *)(param_1 + 0x2c),
                          *(undefined4 *)(param_1 + 0x30));
  ...
  uVar1 = FUN_002143b0(local_10 + *(int *)(param_1 + 0x38),*(undefined4 *)(param_1 + 0x3c) ...
  *param_2 = uVar1;
  uVar1 = FUN_00219a88(local_10 + *(int *)(param_1 + 0x38),*(undefined4 *)(param_1 + 0x3c) ...
  uVar1 = FUN_0021c998(local_10 + *(int *)(param_1 + 0x38),*(undefined4 *)(param_1 + 0x3c));
```

The three checksum algorithms are used in different flag branches; their inputs are a mapped module base (`local_10`), a segment-relative offset (`*(param_1 + 0x38)`), and a length (`*(param_1 + 0x3c)`). This is the static proof that `libanogs.so` can integrity-check code segments it did not have to load from its own ELF.

### Evidence — reporting transport

`FUN_003753d4` (Ghidra `0x003753d4`) is the report constructor seen in `analysis/evidence/libanogs/anogs_decomp_new.txt`; its header cites `tdm_report @ 00375400` and `COREREPORT @ 00375462`. It calls `FUN_0038cbf0(0xc2ee)`, `FUN_00375824()`, `FUN_0035eedc(...)`, and allocates an `0x10`-byte wrapper through `FUN_003a4094(0x10)`.

`FUN_000f3fec` (Ghidra `0x000f3fec`) cites `ReportComplaint` at `0x000f4656` and builds a formatted report with helpers `FUN_0035ee64`, `FUN_0035d732`, and `FUN_0035ef02`, plus string IDs `0x649d`, `0xb4df`, `0x60ed`, `0x33fc`, and `0xc060`. The string `init_info->tss_sdk_send_data_to_svr:%p` is the transport send-callback log line, and `tdm_dev_info` / `MRPCS_ANDROID` name device and protocol tags.

### Evidence — emulator and root fields

`FUN_000ec804` (Ghidra `0x000ec804`) cites `|emulator_name=` at `0x000ed192`. The plaintext strings `mt2_no_root` (`0x60f77`) and `name=%s|rate=%.2f|is_root=%d` (`0x66283`) show the report schema for a root check with a name and a rate. `debugger=%s` (`0x5fd99`) and `debugger:%s` (`0x60c8c`) are the debugger-state report strings.

## What this note does not prove

- Runtime ban causation. Nothing in this repo ran the game against a modified build to observe a ban; the four proven causes are cited from Lixense and my static evidence corroborates the mechanisms present in this build.
- The exact certificate-parsing algorithm or the `TSS_SDK_SIGDATA` blob format.

## Reproduce

```bash
grep -E "apk_path|CertMD5|TSS_SDK_SIGDATA|emulator_name|is_root|debugger|tdm_report|COREREPORT" analysis/evidence/libanogs/libanogs_strings.tsv
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 00241b44 0024267c 000f0d0c
```
