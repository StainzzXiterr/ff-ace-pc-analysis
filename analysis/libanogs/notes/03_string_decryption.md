# libanogs.so — String Tables and Decoder Architecture

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## Summary

The current `libanogs.so` contains 15,946 ASCII strings of length >= 4 in `.rodata`/`.dynstr` (`libanogs_strings.tsv`, 304,501 bytes). That is far more plaintext than a purely encrypted table would suggest, but the sensitive runtime tables are still resolved through helper functions rather than used as direct string literals. Ghidra's string cross-reference pass found 68 keyword hits across the file and 13 functions that directly consume at least one of those keyword strings (`analysis/evidence/libanogs/anogs_decomp_new.txt`, header `FUNCTIONS CONSUMING STRINGS: 13`).

The two layers observed:

1. **Indexed string lookup.** Functions such as `FUN_0038bdd0`, `FUN_0038cbf0`, `FUN_0038d0b8`, `FUN_0038d4b4`, `FUN_0038ccbc`, `FUN_0038f098`, `FUN_0038f7c4`, `FUN_0014417c` take small integer IDs (`0xc5c`, `0xc2ee`, `0x649d`, `0xb4df`, `0x60ed`, `0x33fc`, `0xc060`) and return pointers used as format strings. IDs are resolved through per-build tables; the ID-to-text mapping was not reconstructed in this pass.
2. **Plaintext report/field names.** Field names and format strings used for telemetry are plain ASCII in `.rodata`.

Lixense reported >2,000 encrypted strings and a hex-stream decoder in the OB54 build (`sub_36D730` in their RVA numbering). In this build we did not recover a single canonical hex decoder; the resolver helpers and the plaintext table together explain the observed strings, and the flattening makes a static-only decoder reconstruction incomplete.

## Evidence — plaintext string families

Selected rows from `libanogs_strings.tsv` (file offsets are virtual addresses in `.rodata`/`.dynstr`; the `.data` symbol `TSS_SDK_SIGDATA` is at VA `0x39f100`):

| VA | String | Category |
|---|---|---|
| `0x5f258` | `ms_scan_start` | scan protocol event |
| `0x5f4da` | `CertMD5` | certificate field |
| `0x5f61c` | `apk_path` | APK metadata |
| `0x5fb4e` | `tdm_report` | telemetry channel |
| `0x5fd99` | `debugger=%s` | debugger report field |
| `0x60213` | `inline_hook_opcode_dismatch` | code-integrity reason |
| `0x6043b` | `ReportComplaint` | report API |
| `0x60969` | `set_inline_hook_error` | code-integrity reason |
| `0x60a90` | `init_info->tss_sdk_send_data_to_svr:%p` | transport log |
| `0x60c8c` | `debugger:%s` | debugger report field |
| `0x6174a` | `debugger` | debug flag |
| `0x61ba4` | `wild scan` | scan descriptor |
| `0x62d05` | `COREREPORT` | report channel |
| `0x626e2` | `mrpcs_data_crc_error` | MRPCS integrity error |
| `0x63330` | `mrpcs_data_len_error` | MRPCS framing error |
| `0x6367e` | `mrpcs_common_data_not_match!` | MRPCS integrity error |
| `0x64511` | `ms_set_inlie_hook` | inline-integrity event |
| `0x64f43` | `tdm_dev_info` | device telemetry |
| `0x6507d` | `|emulator_name=` | emulator report field |
| `0x65acc` | `mrpcs_lib` | MRPCS library tag |
| `0x65dd5` | `ms_hook_opcode` | inline-integrity event |
| `0x65f6e` | `com.dts.freefireth` | package name |
| `0x660d6` | `com.ace.gamesafe4` | Java package fragment |
| `0x66283` | `name=%s|rate=%.2f|is_root=%d` | root-scan report |
| `0x667f2` | `mrpcs_data_mode_name_len_error` | MRPCS framing error |
| `0x39f100` | `TSS_SDK_SIGDATA` | signature data marker |

Other plaintext fragments seen: `apk_path:%s`, `/data/data/%s/files`, `/sdcard/Android/data`, `key=%s|allow=%d`, `mt2_no_root`, `send_ct_%d:%p|%d|%d`, `ms_rule_exe_fail`, `ms_rule_op_is_change`, `ms_game_remain`, `ms_game_data_toolong`, `ms_push_game`, `ms_fc_start`, `mrpcs_download_data_thread_start_failed!`, `mrpcs_scan_thread_start_failed!`, `mrpcs_send_data_thread_start_failed!`.

### Dispatcher function `FUN_0025bc4c`

Ghidra `0x0025bc4c` is the only function whose decompile explicitly cites the MS/MRPCS reason strings. In `analysis/evidence/libanogs/strfuncs_clean.txt` the header lists each reason with its call-site address:

```
reasons: inline_hook_opcode_dismatch @ 0025c378; inline_hook_opcode_dismatch @ 0025c390;
mrpcs_common_data_not_match! @ 0025c6d4; mrpcs_data_crc_error @ 0025be74;
mrpcs_data_len_error @ 0025bec4; mrpcs_data_mode_name_len_error @ 0025bf14;
mrpcs_download_data_thread_start_failed! @ 0025c630;
mrpcs_scan_thread_start_failed! @ 0025c590;
mrpcs_send_data_thread_start_failed! @ 0025c5e0;
mrpcs_single_data_not_match! @ 0025c684; ms_data_mod_info @ 0025c010;
ms_fc_start @ 0025c538; ms_game_data_toolong @ 0025ca64; ms_game_remain @ 0025ca14;
ms_hook_opcode @ 0025c404; ms_push_game @ 0025c9c4; ms_rule_exe_fail @ 0025cca4;
ms_rule_op_is_change @ 0025cdd4; ms_scan_start @ 0025c588; ms_set_inlie_hook @ 0025c314;
send_data_to_game_data_remain_count @ 0025ca1c;
send_data_to_game_pack_data_too_long @ 0025ca6c
```

The decompile uses small integer IDs (`FUN_0038d0b8(0x33fc)`, `FUN_0035ee64`, `FUN_0035ef02`) to build report strings before calling `FUN_0025b8fc`; the text itself is resolved at runtime.

### Flattening and opaque predicates

All 13 string-consuming functions examined are control-flow flattened with 32-bit state constants and opaque checks. Example from `FUN_00348c1c` (Ghidra `0x00348c1c`, a string-consuming scanner helper that cites `wild scan` at `0x348dde`):

```c
if ((((pcVar7[uVar2] == cVar10) && (pcVar7[uVar2 - 1] == cVar1)) && (*pcVar7 == *pcVar5)) &&
    (pcVar7[1] == pcVar5[1])) {
  ...
}
```

The deep nesting and duplicated state updates are decompiler noise from flattening, not separate logic.

## What this proves

- The report vocabulary and reason strings are present in plaintext and are consumed by a single central dispatcher (`FUN_0025bc4c`).
- The string-processed API covers scan start/stop, MRPCS framing, inline-integrity reasons, debugger and root fields, emulator naming, and certificate fields.
- The strings are not a complete decoder inventory: indexed helper calls remain unresolved.

## What this does not prove

- A complete ID-to-string map for `FUN_0038bdd0`/`FUN_0038cbf0`/`FUN_0038f7c4` and friends.
- The decoder-variant count Lixense reports (92). Our Ghidra pass did not reproduce that count or the `sub_36D730` hex unpacker at an equivalent RVA.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_decomp_new.txt 0025bc4c 00348c1c 0038c1e0 003753d4 003744b0 003737bc 00375540 0038c15c 0038c308 000f3fec 000ec804 002e9d04 00388ddc
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 0025bc4c
```
