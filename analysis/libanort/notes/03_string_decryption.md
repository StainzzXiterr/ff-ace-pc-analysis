# libanort.so — String Obfuscation

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## Summary

`libanort.so` is much quieter than `libanogs.so` in plaintext. The `.rodata` section is `0x3cad0` bytes (249,552) and the ASCII string extractor reports 4,701 strings (versus 15,946 for `libanogs.so`). Most of those are ELF/compiler metadata and imported symbol names. Keyword grep found only 57 hits, concentrated in:

- dynstr symbol names (`ELF_HOOK_BRIDGE_stub*`, `xx*`, `unwind_xx_*`, `libanogs.so`, `AnoSDKIoctl`, `libanogs` imports);
- six runtime literals: `dl.castle.freefiremobile.com`, `csoversea.stronghold.freefiremobile.com`, `com.dts.freefireth`, `TSS_SDK_SIGDATA`, the 32-hex constant `496f2b4b36fd098230244139b444d4ae`, and `libanort.so`;
- compiler version text.

Ghidra's string cross-reference pass identified 14 functions directly consuming a keyword string (`analysis/evidence/libanort/anort_snap.txt`, `FUNCTIONS CONSUMING STRINGS: 14`). That is not enough to explain the library's detection vocabulary, which is resolved through an indexed string accessor.

## Evidence

### Indexed string accessor `FUN_0010f6a4`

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

### Decoder-adjacent functions

The functions Ghidra flagged as consuming strings (`analysis/evidence/libanort/anort_decomp.txt`) include:

```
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

`FUN_00113ef4` contains bit-buffer/time-stamp-style arithmetic and constant tables resembling zlib (`deflate`/`inflate`), which suggests compressed embedded data in addition to the indexed strings. The exact compressed-blob decoder and its key schedule were not reconstructed.

### Control-flow flattening

Every key function examined is flattened. `JNI_OnLoad` (`0x0001fb48`), `unwind_xx_info_query` (`0x000c0732`), `FUN_000a8fb4` (`0x000a8fb4`), `FUN_0011a7c4`, `FUN_0011a870`, `FUN_0012e2a2`, `FUN_001293cc`, `FUN_00138ca4`, `FUN_000a9282` all use 32-bit state machines with opaque predicates. `FUN_000e237c`, for example, fills 64 regions of `0x400`/`0x1000` bytes with a rolling arithmetic word (`iStack_1c = iStack_1c * (int)&iStack_1c + iVar3`) and then calls through a stack pointer; that is a memory/execution-engine setup routine, not ordinary C.

### Plaintext string inventory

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

## What this proves

- `libanort` stores its real string table behind an indexed accessor (`FUN_0010f6a4`), with a second byte-table layer (`FUN_0010a186` / `FUN_00128970` / `FUN_0012897c`).
- Public plaintext strings are limited to endpoint names, package/library names, a 32-hex constant, and compiler metadata.
- 14 string-consuming functions and heavy flattening exist; `FUN_00113ef4` is compression-shaped.

## What this does not prove

- The content of the indexed string table, including Java class/method names or scan targets.
- The decoding algorithm or key for `FUN_0010f6a4`.
- The role of the 32-hex constant `496f2b4b36fd098230244139b444d4ae` (it is 16 bytes hex, possibly an ID/hash not a cryptographic key; no use is inferred).

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0001f7b8 001293cc 0010a186
grep -n "FUN_0010f6a4(" analysis/evidence/libanort/anort_key_clean.txt
```
