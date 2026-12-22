# libanogs.so — String Tables and Decoder Architecture

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## What this note proves

The current `libanogs.so` contains 15,946 ASCII strings of length >= 4 in `.rodata`/`.dynstr` (`libanogs_strings.tsv`, 304,501 bytes). That is far more plaintext than a purely encrypted table would suggest, but the sensitive runtime tables are still resolved through helper functions rather than used as direct string literals. Ghidra's string cross-reference pass found 68 keyword hits across the file and 13 functions that directly consume at least one of those keyword strings (`analysis/evidence/libanogs/anogs_decomp_new.txt`, header `FUNCTIONS CONSUMING STRINGS: 13`). Two layers are visible: an indexed string lookup that takes small integer IDs and returns format strings, and plaintext report/field names in `.rodata`.

## Worked example — `FUN_0025bc4c` dispatches a reason code into a report branch

`FUN_0025bc4c` is the central reason-string dispatcher: it takes a report structure and an event value, picks a switch case, and formats the matching reason through `FUN_0025b8fc`. Four decompiled lines from `analysis/evidence/libanogs/strfuncs_clean.txt`:

```c
uVar3 = FUN_001d627c(param_2);
switch(uVar3) {
case 0:
  if ((5 < *param_1) && ((*(byte *)(DAT_0025ce30 + 0x25be60) & 1) != 0)) {
```

Line 1 calls `FUN_001d627c(param_2)` to extract a small reason/event code from the second argument. Line 2 branches on that code. Line 3 labels the first case, where the following block selects the `mrpcs_data_crc_error` text and address pair from the dispatcher's table. Line 4 checks two conditions before formatting: the structure's first word is greater than 5, and a runtime flag byte derived from `DAT_0025ce30 + 0x25be60` is set. In plain terms: decode the event into a case number, and when the case is zero and the report passes its size and flag gates, emit the matching reason string through `FUN_0025b8fc`.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| The string table is mostly plaintext | Most strings in `libanogs.so` are readable ASCII, not an encrypted blob. | 15,946 strings >= 4 bytes, 304,501 bytes in `libanogs_strings.tsv`. |
| Keyword consumers are limited | Only 13 functions directly reference the 68 keyword hits. | `anogs_decomp_new.txt` header `FUNCTIONS CONSUMING STRINGS: 13`. |
| Indexed lookup layer exists | Several small helpers map integer IDs to format strings that are not direct literals. | Helpers `FUN_0038bdd0`, `FUN_0038cbf0`, `FUN_0038d0b8`, `FUN_0038d4b4`, `FUN_0038ccbc`, `FUN_0038f098`, `FUN_0038f7c4`, `FUN_0014417c`; IDs include `0xc5c`, `0xc2ee`, `0x649d`, `0xb4df`, `0x60ed`, `0x33fc`, `0xc060`. |
| One central reason dispatcher exists | The MS/MRPCS reason vocabulary is routed through a single flattened function. | `FUN_0025bc4c` at Ghidra `0x0025bc4c`; call-site addresses in `strfuncs_clean.txt`. |
| Report vocabulary covers scan, integrity, debugger, and root | The plaintext strings describe the fields the library can report. | String table below and `strfuncs_clean.txt`. |
| The older decoder count did not reproduce | The 92-variant decoder and `sub_36D730` did not appear as one canonical helper in this build. | Lixense reported >2,000 encrypted strings and the OB54 hex-stream decoder; this pass found indexed helpers plus plaintext instead. |

### Evidence — plaintext string families

Selected rows from `libanogs_strings.tsv` (the offsets are ELF virtual addresses in `.rodata`/`.dynstr`; the `.data` symbol `TSS_SDK_SIGDATA` is at VA `0x39f100`):

| VA | String | What it is |
|---|---|---|
| `0x5f258` | `ms_scan_start` | Scan protocol event |
| `0x5f4da` | `CertMD5` | Certificate field |
| `0x5f61c` | `apk_path` | APK metadata |
| `0x5fb4e` | `tdm_report` | Telemetry channel |
| `0x5fd99` | `debugger=%s` | Debugger report field |
| `0x60213` | `inline_hook_opcode_dismatch` | Code-integrity reason |
| `0x6043b` | `ReportComplaint` | Report API |
| `0x60969` | `set_inline_hook_error` | Code-integrity reason |
| `0x60a90` | `init_info->tss_sdk_send_data_to_svr:%p` | Transport log |
| `0x60c8c` | `debugger:%s` | Debugger report field |
| `0x6174a` | `debugger` | Debug flag |
| `0x61ba4` | `wild scan` | Scan descriptor |
| `0x62d05` | `COREREPORT` | Report channel |
| `0x626e2` | `mrpcs_data_crc_error` | MRPCS integrity error |
| `0x63330` | `mrpcs_data_len_error` | MRPCS framing error |
| `0x6367e` | `mrpcs_common_data_not_match!` | MRPCS integrity error |
| `0x64511` | `ms_set_inlie_hook` | Inline-integrity event |
| `0x64f43` | `tdm_dev_info` | Device telemetry |
| `0x6507d` | `|emulator_name=` | Emulator report field |
| `0x65acc` | `mrpcs_lib` | MRPCS library tag |
| `0x65dd5` | `ms_hook_opcode` | Inline-integrity event |
| `0x65f6e` | `com.dts.freefireth` | Package name |
| `0x660d6` | `com.ace.gamesafe4` | Java package fragment |
| `0x66283` | `name=%s|rate=%.2f|is_root=%d` | Root-scan report |
| `0x667f2` | `mrpcs_data_mode_name_len_error` | MRPCS framing error |
| `0x39f100` | `TSS_SDK_SIGDATA` | Signature data marker |

Other plaintext fragments I saw: `apk_path:%s`, `/data/data/%s/files`, `/sdcard/Android/data`, `key=%s|allow=%d`, `mt2_no_root`, `send_ct_%d:%p|%d|%d`, `ms_rule_exe_fail`, `ms_rule_op_is_change`, `ms_game_remain`, `ms_game_data_toolong`, `ms_push_game`, `ms_fc_start`, `mrpcs_download_data_thread_start_failed!`, `mrpcs_scan_thread_start_failed!`, `mrpcs_send_data_thread_start_failed!`.

### Evidence — `FUN_0025bc4c` reason call sites

Ghidra `0x0025bc4c` is the only function whose decompile explicitly cites the MS/MRPCS reason strings. In `analysis/evidence/libanogs/strfuncs_clean.txt` the header lists each reason with its call-site address:

| Reason string | Call-site address (Ghidra) |
|---|---|
| `inline_hook_opcode_dismatch` | `0x0025c378`, `0x0025c390` |
| `mrpcs_common_data_not_match!` | `0x0025c6d4` |
| `mrpcs_data_crc_error` | `0x0025be74` |
| `mrpcs_data_len_error` | `0x0025bec4` |
| `mrpcs_data_mode_name_len_error` | `0x0025bf14` |
| `mrpcs_download_data_thread_start_failed!` | `0x0025c630` |
| `mrpcs_scan_thread_start_failed!` | `0x0025c590` |
| `mrpcs_send_data_thread_start_failed!` | `0x0025c5e0` |
| `mrpcs_single_data_not_match!` | `0x0025c684` |
| `ms_data_mod_info` | `0x0025c010` |
| `ms_fc_start` | `0x0025c538` |
| `ms_game_data_toolong` | `0x0025ca64` |
| `ms_game_remain` | `0x0025ca14` |
| `ms_hook_opcode` | `0x0025c404` |
| `ms_push_game` | `0x0025c9c4` |
| `ms_rule_exe_fail` | `0x0025cca4` |
| `ms_rule_op_is_change` | `0x0025cdd4` |
| `ms_scan_start` | `0x0025c588` |
| `ms_set_inlie_hook` | `0x0025c314` |
| `send_data_to_game_data_remain_count` | `0x0025ca1c` |
| `send_data_to_game_pack_data_too_long` | `0x0025ca6c` |

The decompile also uses small integer IDs (`FUN_0038d0b8(0x33fc)`, `FUN_0035ee64`, `FUN_0035ef02`) to build report strings before calling `FUN_0025b8fc`; the text itself is resolved at runtime.

### Evidence — flattening and opaque predicates

All 13 string-consuming functions I examined are control-flow flattened with 32-bit state constants and opaque checks. This example is from `FUN_00348c1c` (Ghidra `0x00348c1c`, a string-consuming scanner helper that cites `wild scan` at `0x348dde`):

```c
if ((((pcVar7[uVar2] == cVar10) && (pcVar7[uVar2 - 1] == cVar1)) && (*pcVar7 == *pcVar5)) &&
    (pcVar7[1] == pcVar5[1])) {
  ...
}
```

The deep nesting and duplicated state updates are decompiler noise from flattening, not separate logic.

## What this note does not prove

- A complete ID-to-string map for `FUN_0038bdd0`/`FUN_0038cbf0`/`FUN_0038f7c4` and the other indexed helpers.
- The decoder-variant count Lixense reports (92). My Ghidra pass did not reproduce that count or the `sub_36D730` hex unpacker at an equivalent RVA.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_decomp_new.txt 0025bc4c 00348c1c 0038c1e0 003753d4 003744b0 003737bc 00375540 0038c15c 0038c308 000f3fec 000ec804 002e9d04 00388ddc
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 0025bc4c
```
