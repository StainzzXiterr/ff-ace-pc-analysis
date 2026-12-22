# Comparison: This PC Build vs Lixense's OB54 Analysis

Sources:

- This build: `com.dts.freefireth` `1.135.1` / `2019121489`, ACE `XCLOUD_VERSION_ACE_7.7.50.28931`, extracted from the live rooted BlueStacks CN instance. Evidence in `../analysis/evidence/`.
- Lixense: [Lixense/ff-ace-anticheat-analysis](https://github.com/Lixense/ff-ace-anticheat-analysis), OB54 `v1.126.1` / versionCode `2019120776`, extracted from `artifacts/split_v7a.apk`. Numbers below come from the downloaded README, `analysis_PROVEN_DETECTION.md`, identity files, and notes 01–05.

Address note: Lixense reports RVAs without a base (e.g. `0x231B44`). Ghidra in this repo maps the ELF at `0x10000`, so the same function appears as `0x00241b44`; subtracting `0x10000` gives the Lixense-style RVA.

## 1. Binary identity

| File | This PC build | Lixense OB54 | Match |
|---|---|---|---|
| `libanogs.so` md5 | `9c191a8d3e38e8e49245db0529411378` | `2810a5336fe644240a8d23885c7c5de4` | no |
| `libanogs.so` size | 3,973,352 | 3,973,352 | same size, different bytes |
| `libanort.so` md5 | `38c25224cae58ea54a7f6f3fee53a7f5` | `45cdcf19a674fc7336bb5c560e13f11a` | no |
| `libanort.so` size | 1,579,092 | 1,406,804 | no |

Stale local copy for reference (previously stored in the local `RE/anogs` folder, not published): `libanogs.so` md5 `9647b8b5206abf22f5f797b3fc26df3f`, `libanort.so` md5 `1462d4ec1435f23a19ae71f95de300b2`.

`libanogs.so` current vs stale local: byte-identical except 259 bytes in `.data` (`0x39ee28-0x39ee2b`, `0x39f150-0x39f1df`, `0x39f1e1-0x39f24f`). `.text` identical; the saved Ghidra project applies to current `.text`.

## 2. Section layout

| Section | `libanogs.so` (this build) | `libanort.so` (this build) |
|---|---|---|
| sections | 28 | 29 |
| `.text` | VA `0xd55e0`, size `0x2c3484` | VA `0xf490`, size `0x12ac30` |
| `.rodata` | VA `0x5f0f0`, size `0x764ec` | VA `0x144698`, size `0x3cad0` |
| `.data` | VA `0x3a6e00`, off `0x39ee00`, size `0x2ad38` | VA `0x181200`, off `0x179200`, size `0x7f44` |
| `.bss` | — | VA `0x189148`, off `0x181144`, size `0x3b74` |
| `.init_array` | `0x10c` bytes = 67 entries | `0x10` bytes = 4 entries |
| toolchain | clang 18.0.3 / LLD, Android | clang 18.0.3 / LLD, Android |

## 3. Exports

| Library | Lixense | This build | Delta |
|---|---|---|---|
| `libanogs.so` | 21 `AnoSDK*` exports | 21 (20 `AnoSDK*` + `JNI_OnLoad`) | same count/shape |
| `libanort.so` | 6 defined exports (per pre-build local: `JNI_OnLoad`, `g_acf_array`, `g_aco_array`, `tp_syscall_imp`, `unwind_xx_info_query`, `unwind_xx_ioctl`) | 35 defined exports | +29: `___cxa`, 12 `ELF_HOOK_BRIDGE_stub0..11`, 16 `xx0..xxf` |

The current `libanort.so` table values: `g_acf_array` 216 bytes (was 212 in the old local build), `g_aco_array` 84 bytes (was 80), `ELF_HOOK_BRIDGE_stub*` 96 bytes each (all zero bytes), `xx0..xxf` 66 bytes each (save-context trampolines).

## 4. SVC / syscall counts

| Measure | Lixense OB54 | This PC build |
|---|---|---|
| `libanogs.so` SVC instructions (Ghidra listing) | Lixense's README states "libanort.so ... 114 raw ARM SVC syscall sites" and describes the raw SVC bank as living in `libanort`; Lixense's own summary counts: 114 SVC sites, 561 VM call sites | **2** (`0x00071ef6 svc 0xd3`, `0x00074c7a svc 0xda`, both outside recovered functions) |
| `libanort.so` SVC instructions | 114 cited / `tp_syscall_imp@0x108AF0` gateway + `exit_group` SVC sites (108 of 114 with R7=0xF8) | **109** Ghidra `svc 0x0`; **107** in **106** functions (dense bank `FUN_0010a186`–`FUN_0010f686`; plus `FUN_0001f7b8`, `FUN_00032f38` ×2, `FUN_00033184`, `FUN_000e237c`, `FUN_0012640c`, `FUN_00126534`) |
| Raw byte-pattern candidates (this build, section-restricted) | n/a | `libanogs`: 135 Thumb halfwords / 2 ARM words. `libanort`: 111 Thumb / 53 ARM. **Not** syscall counts |
| libc `syscall()` calls in `libanogs` | not cited as primary | 9 call instructions in 5 functions (`FUN_002cdd78` holds 4) |

The 114 vs 109/2 difference is real and is reported as a delta, not reconciled. Our raw scan counts cannot be compared to Lixense's 114 because Lixense counted executed ARM-mode SVC instruction sites in their binary, not raw halfword candidates.

## 5. Detector / finding comparison

| Lixense finding | Lixense address (RVA) | This build (Ghidra / RVA) | Status |
|---|---|---|---|
| `AnoSDKInit` boot gateway | `0xE6E04` | `AnoSDKInit` RVA `0xe6e04` → Ghidra `0x000f6e04` | same; calls `FUN_000ed960` → `FUN_000ebc9c` |
| Init worker `sub_DBC9C` with kill at `0xDC146` | `0xDBC9C` / `0xDC146` | `FUN_000ebc9c` RVA `0xdbc9c`; kill at Ghidra `0x000ec146` | same RVA, same kill call site `blx kill` |
| Thin trampoline `sub_DD960` | `0xDD960` | `FUN_000ed960` RVA `0xdd960` | same |
| Monitor registrar `sub_36570C` | `0x36570C` | `FUN_0037570c` RVA `0x36570c` called with event codes | same |
| APK/module CRC `sub_231B44` | `0x231B44` | `FUN_00241b44` RVA `0x231b44` | same; maps module segment, three checksum helpers `FUN_002143b0`, `FUN_00219a88`, `FUN_0021c998` |
| CRC dispatcher `sub_23267C` | `0x23267C` | `FUN_0024267c` RVA `0x23267c` | same; 21-case switch on `+0x28` |
| Inline-integrity reason strings | `inline_hook_opcode_dismatch`, `set_inline_hook_error`, `ms_hook_opcode`, `ms_set_inlie_hook` | same strings, consumed by `FUN_0025bc4c` (Ghidra `0x0025bc4c`) | same vocabulary |
| `AnoSDKOnRecvSignature` → `sub_E0D0C` | `0xE0D0C` | `FUN_000f0d0c` RVA `0xe0d0c` | same |
| `CertMD5` string | `0x5F4DA` | `0x5f4da` | same |
| `cert_md5=%s\|apk_hash_1\|apk_hash_2\|txt_seg_crc` | `~0x5F5C9` | Plaintext fields `CertMD5`, `apk_path`, `cert_md5` family present; the single combined format string was not recovered verbatim | partial |
| Inline-modification detector `sub_17A590` / `sub_34EE46` / `sub_2E7DF0` (prior analysis' labels) | `0x17A590`, `0x34EE46`, `0x2E7DF0` | Not individually decompiled in this pass. Reason vocabulary + checksum dispatch present | not mapped (gap) |
| `libanort` file checksum `sub_5B87C` | `0x5B87C` | Not mapped in this pass; `fopen`/`fread` wrappers `FUN_000c2750`, `FUN_0006e6dc` and `fstat` in `FUN_000742c4`, `FUN_00074a3e`, `FUN_000773c6` present | not mapped (gap) |
| `libanort` APK Sig Block 42 parser `sub_851D8` | `0x851D8` | Not mapped at equivalent RVA in this pass | not mapped (gap) |
| `libanort` checksum VM `sub_E24BC` | `0xE24BC` | Not recovered at equivalent RVA. Static shape: `FUN_000e237c` 64-region initialiser; byte-table layer `FUN_0010a186` | different shape / not mapped |
| `libanort` self-kill `sub_ED584` `kill(getpid(), 9)` | `0xED584` | `FUN_0011a7c4` (`0x0011a82e`) and `FUN_0011a870` (`0x0011a8da`): `mmap RW → getpid → kill(pid,9) → mprotect RX`; `FUN_000a8fb4` ×2; PLT `0x0014a470` | kill mechanism proven, different function addresses |
| `libanort` `tp_syscall_imp` | `0x108AF0` | Export `tp_syscall_imp` RVA `0x128ec0`, size 0 (Ghidra `.dynsym`) | present, different RVA |
| `libanort` basename table `sub_1FB6C` | `0x1FB6C` | `FUN_0001f7b8` RVA `0xf7b8` is a procfs parser; indexed basename-table equivalence not confirmed | partial |
| `libanort` `exit_group` SVC sites | `0xd6fc` + 107 others (R7=0xF8) | SVC bank present (109 Ghidra sites) but R7 values were not classified per site in this pass | count matches in spirit, classification not done |
| `libanort` report sink `sub_60D86`, uploader `sub_B6CDC` | `0x60D86`, `0xB6CDC` | Independent transport proven structurally: local Unix socket `FUN_00124ed2`, `socket` `FUN_001256a8`, `sendto` `FUN_000979ee` / `FUN_00097d2a` / `FUN_001256fe` / `FUN_001494cc`, endpoints in `.rodata` | present, different addresses |
| `libanort` report aggregator `sub_58970`, fn-ptr table `off_11E734` | `0x58970`, `0x11E734` | Not mapped in this pass; `g_acf_array` / `g_aco_array` exported tables present | not mapped (gap) |
| String decoder | 92-variant XOR/rolling decoder; hex unpacker `sub_36D730`; >2,000 encrypted strings | Not reconstructed. `libanogs`: plaintext 15,946 ASCII strings + indexed helpers (`FUN_0038bdd0`, `FUN_0038cbf0`, `FUN_0038d0b8`, `FUN_0038d4b4`, `FUN_0038ccbc`, `FUN_0038f098`, `FUN_0038f7c4`, `FUN_0014417c`); `libanort`: indexed accessor `FUN_0010f6a4`, byte-table `FUN_0010a186`, zlib-shaped `FUN_00113ef4` | not reproduced (gap) |
| `libanogs` string table size | ~15k strings implied | 15,946 ASCII strings >= 4 bytes (`libanogs_strings.tsv`) | n/a |
| `libanogs` SVC count / syscalls | 114 cited in README as libanort; summary "114 SVC sites" | 2 SVC in `libanogs`, 109 in `libanort`; raw candidates 135 / 111 + 2 / 53 ARM | mismatch documented |
| `libanogs` init_array | 67 Thumb ctors (slots `0x3A23B4..0x3A24AC`) | `.init_array` `0x10c` = 67 entries (slots not individually verified) | size matches |

## 6. Surviving / new findings only visible from this side

- **New `libanort` exports**: `ELF_HOOK_BRIDGE_stub0..11` (empty 96-byte slots), `xx0..xxf` (66-byte save-context trampolines), `___cxa`. None exist in the old local build or Lixense's 6-export build.
- **`libanogs` `.data` build delta**: `#T#E#R#S#I#G#START#` at `0x39ee08`; 4-byte token at `0x39ee28` (`0x6aa04d81` → `0x6b09142f`); ~0x110-byte rotated block `0x39f150`–`0x39f24f`; total 259 differing bytes, zero in `.text`.
- **`libanort` `g_acf_array` / `g_aco_array` growth**: 216 bytes (54 words) / 84 bytes (21 words), versus 212 / 80 bytes in the older local build.
- **`libanort` `unwind_xx_info_query` / `unwind_xx_ioctl`**: exports present; `unwind_xx_info_query` at Ghidra `0x000c0732` (652 bytes), `unwind_xx_ioctl` at `0x000c09be` (1806 bytes); they dispatch to `FUN_001259c8` / `FUN_00125b70`.
- **`libanort` `JNI_OnLoad` registers 7 native methods** and returns `0x10004` / `-1`; its class and method names come from `FUN_0010f6a4` and are not plaintext.
- **`libanort` `prctl(4,1,0,0,0)`** (`PR_SET_DUMPABLE`) in `FUN_00138ca4` (`0x00138cf8`).
- **`libanort` 16-byte hex constant** `496f2b4b36fd098230244139b444d4ae` at `0x1436a4` and `0x17ff54`.

## 7. Summary of the diff

| Axis | Same | Different |
|---|---|---|
| `libanogs.so` code | `.text` matches stale local copy; export count 21; `AnoSDKInit` → `FUN_000ed960` → `FUN_000ebc9c` chain; kill at RVA `0xdc146`; CRC dispatcher at `0x23267c` → `0x231b44`; reason vocabulary; `AnoSDKOnRecvSignature` → `0xe0d0c`; `CertMD5`; 67-entry init_array | md5 vs Lixense; `.data` 259-byte delta vs stale local; SVC count (2 vs Lixense's cited raw-bank count); decoder reconstruction not reproduced |
| `libanort.so` | guard role; `kill(getpid(),9)` self-kill shape; raw SVC bank concept; `tp_syscall_imp` export; `unwind_xx_*` exports; `g_acf_array` / `g_aco_array` | md5, size (+172,288 vs both Lixense and the stale local build); exports 35 vs 6; address mapping for checksum VM / self-kill / scanners not matched; indexed string layer not decoded |
| Analysis method | static, address + excerpt + repro | Ghidra 12.2 headless vs Lixense IDA Pro Hex-Rays; our tool wrappers ship in `../tools/`, not IDA scripts |

The honest headline: **the outward-facing library (`libanogs.so`) is the same code family as the mobile build and the previous local build; the guard library (`libanort.so`) changed materially in the current PC build.** The four proven causes are statically present. The exact numeric counters from Lixense (114 SVC, 561 VM calls, 92 decoder variants) are not reproduced in this pass and are not claimed.
