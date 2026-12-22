# libanort.so — String Obfuscation

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## What this note proves

`libanort.so` is much quieter than `libanogs.so` in plaintext. The `.rodata` section is `0x3cad0` bytes (249,552) and the ASCII string extractor reports 4,701 strings (versus 15,946 for `libanogs.so`). Most of those are ELF/compiler metadata and imported symbol names. Keyword grep found only 57 hits, concentrated in dynstr symbol names (`ELF_HOOK_BRIDGE_stub*`, `xx*`, `unwind_xx_*`, `libanogs.so`, `AnoSDKIoctl`, `libanogs` imports); six runtime literals (`dl.castle.freefiremobile.com`, `csoversea.stronghold.freefiremobile.com`, `com.dts.freefireth`, `TSS_SDK_SIGDATA`, the 32-hex constant `496f2b4b36fd098230244139b444d4ae`, and `libanort.so`); and compiler version text. Ghidra's string cross-reference pass identified 14 functions directly consuming a keyword string (`analysis/evidence/libanort/anort_snap.txt`, `FUNCTIONS CONSUMING STRINGS: 14`). That is not enough to explain the library's detection vocabulary, which is resolved through an indexed string accessor rather than stored as literals.

## Worked example — `FUN_0010a186` indexes two runtime-resolved tables one byte at a time

`FUN_0010a186` is the byte-table accessor at the head of the dense SVC bank; the indexed string accessor `FUN_0010f6a4` layers on top of it. Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt` show how it resolves its two bases:

```c
iVar3 = FUN_00128970();
pbVar16 = (byte *)(iVar3 + param_1);
iVar4 = FUN_0012897c();
pcVar15 = (char *)(iVar4 + param_1);
```

Line 1 calls `FUN_00128970()` to obtain the first runtime base pointer. Line 2 computes `pbVar16` as that base plus the requested index `param_1`. Line 3 calls `FUN_0012897c()` to obtain the second runtime base pointer. Line 4 computes `pcVar15` as that second base plus the same index. In plain terms: the function asks two getters for table bases, then reads at the same index into both — an index-to-byte/delta scheme over encoded tables, not a plain string table. `FUN_0010f6a4` itself was not fully decompiled in this pass.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| `.rodata` has mostly metadata strings | The ASCII extractor shows few detection literals and many compiler/ELF strings. | `.rodata` `0x3cad0` bytes; 4,701 ASCII strings; 57 keyword hits. |
| Real strings come from an indexed accessor | The text constants in detection-adjacent functions are fetched by integer ID, not literal. | `FUN_0001f7b8` IDs `0x2e9f`, `0x2e90`, `0x2ec1`, `0x2eef`, `0x2eaf`; `FUN_001293cc` IDs `0x9b1`, `0x2954`, `0x2977`, `0x2938`, `0x140`, `0x29b3`, `0x2997`, `0x28ba`, `0x28d0`; `FUN_00138ca4` IDs `0x2edb`, `0x2c15`. |
| A second byte-table layer exists | The accessor reads encoded bytes from two runtime-resolved tables indexed together. | `FUN_0010a186` calls `FUN_00128970()` and `FUN_0012897c()` and indexes both at `+ index` and `+ index + 1`. |
| Compression-shaped helper exists | One string-consuming function carries zlib-style inflate/deflate arithmetic and constant tables. | `FUN_00113ef4` in `anort_decomp.txt`; exact decoder/key schedule not reconstructed. |
| Plaintext inventory is small and official | The readable strings are endpoint names, package/library names, a 32-hex constant, and metadata. | Table below; `libanort_strings.tsv`. |

### Evidence — indexed string accessor `FUN_0010f6a4`

In the decompile of `FUN_0001f7b8` (a `/proc`-reading routine), all textual constants are obtained by ID:

```c
iVar2 = FUN_0010f6a4(0x2e9f);
...
pcVar3 = (char *)FUN_0010f6a4(0x2e90);
pcVar4 = (char *)FUN_0010f6a4(0x2e90);
...
pcVar4 = (char *)FUN_0010f6a4(0x2ec1);
...
uVar7 = FUN_0010f6a4(0x2eef);
...
pcVar3 = (char *)FUN_0010f6a4(0x2eaf);
sscanf(local_118, pcVar3, &local_11c);
```

IDs seen here: `0x2e9f`, `0x2e90`, `0x2ec1`, `0x2eef`, `0x2eaf`. Similar calls in `FUN_001293cc` use IDs `0x9b1`, `0x2954`, `0x2977`, `0x2938`, `0x140`, `0x29b3`, `0x2997`, `0x28ba`, `0x28d0`; `FUN_00138ca4` uses `0x2edb`, `0x2c15`; `FUN_0010f6a4` is used pervasively.

The accessor's internals are also layered. `FUN_0010a186(int index)` computes two base pointers from `FUN_00128970()` and `FUN_0012897c()`, then indexes both at `+ index` and `+ index + 1`. That is an index-to-byte/delta scheme over encoded tables, not a plain string table. `FUN_0010f6a4` itself was not fully decompiled in this pass.

### Evidence — decoder-adjacent functions

The functions Ghidra flagged as consuming strings (`analysis/evidence/libanort/anort_decomp.txt`) include:

```text
FUN_00113ef4  (zlib-style inflate/deflate helper)
FUN_00138ff4
FUN_00088490
FUN_00113e68
FUN_001218dc
FUN_00139b80
FUN_000d181c
FUN_000d0564
FUN_000d098c
FUN_000d0e78
FUN_00089620
FUN_00121998
FUN_000ccb48
FUN_000d0074
```

`FUN_00113ef4` contains bit-buffer/time-stamp-style arithmetic and constant tables resembling zlib (`deflate`/`inflate`), which suggests compressed embedded data in addition to the indexed strings. I did not reconstruct the exact compressed-blob decoder and its key schedule.

### Evidence — control-flow flattening

Every key function I examined is flattened. `JNI_OnLoad` (`0x0001fb48`), `unwind_xx_info_query` (`0x000c0732`), `FUN_000a8fb4` (`0x000a8fb4`), `FUN_0011a7c4`, `FUN_0011a870`, `FUN_0012e2a2`, `FUN_001293cc`, `FUN_00138ca4`, `FUN_000a9282` all use 32-bit state machines with opaque predicates. `FUN_000e237c`, for example, fills 64 regions of `0x400`/`0x1000` bytes with a rolling arithmetic word (`iStack_1c = iStack_1c * (int)&iStack_1c + iVar3`) and then calls through a stack pointer; that is a memory/execution-engine setup routine, not ordinary C.

### Evidence — plaintext string inventory

From `libanort_strings.tsv`:

| VA | String |
|---|---|
| `0x1436a4` | `496f2b4b36fd098230244139b444d4ae` |
| `0x1436e4` | `dl.castle.freefiremobile.com` |
| `0x143764` | `csoversea.stronghold.freefiremobile.com` |
| `0x143864` | `libanogs.so` |
| `0x1438a4` | `AnoSDKIoctl` |
| `0x1438e4` | `AnoSDKIoctlOld` |
| `0x1802ac` | `com.dts.freefireth` |
| `0x1803ac` | `libanort.so` |
| `0x180b00` | `TSS_SDK_SIGDATA` |

No plaintext instrumentation-framework, rooting, or debugger-detection vocabulary appears in the ASCII extraction for `libanort`; the detection vocabulary is either in the indexed table or compressed blobs. The same is true for the missing Java class names in `JNI_OnLoad`.

## What this note does not prove

- The content of the indexed string table, including Java class/method names or scan targets.
- The decoding algorithm or key for `FUN_0010f6a4`.
- The role of the 32-hex constant `496f2b4b36fd098230244139b444d4ae` (it is 16 bytes hex, possibly an ID/hash not a cryptographic key; I infer no use).

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0001f7b8 001293cc 0010a186
grep -n "FUN_0010f6a4(" analysis/evidence/libanort/anort_key_clean.txt
```
