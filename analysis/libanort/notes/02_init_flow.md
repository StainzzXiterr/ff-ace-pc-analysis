# libanort.so — Init Flow

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## Summary

`libanort.so` is loaded early and exposes `JNI_OnLoad` at ELF value `0xfb49` (Ghidra `0x0001fb48`, RVA `0xfb48`). The static init chain is:

1. `.init_array` (16 bytes, 4 entries) runs before `JNI_OnLoad`.
2. `JNI_OnLoad` retrieves `JNIEnv`, calls `FUN_00117680(DAT_0001ffac + 0x1fdd0)` (a flattened setup/helper chain), obtains/creates the class via `(*env)->FindClass`-shaped vtable call at offset `0x18` with `0x10004` (JNI version 1.4), then calls `FUN_000c6a64()`, `FUN_00123276()`, `FUN_001230de(..., 1)`, and finally registers 7 native methods via `FUN_001237cc(env)`.
3. On success it returns `0x10004`; on failure it returns `0xffffffff`.

`JNI_OnLoad` is control-flow flattened over a 32-bit state (`iStack_3c` constants `0xe20705f8`, `-0xceb4681`, `0x25c4803b`, `0x12238f2a`, `-0x77aa0292`, …). The class and method name strings are resolved through the obfuscated string table (`FUN_0010f6a4`), so no plaintext Java class name appears in the `JNI_OnLoad` decompile.

## Evidence

### JNI_OnLoad (Ghidra `0x0001fb48`)

Excerpt from `analysis/evidence/libanort/anort_key_clean.txt`:

```c
undefined4 JNI_OnLoad(int *param_1)
{
  ...
  /* state -0x1f180fc3 */
  FUN_00117680(DAT_0001ffac + 0x1fdd0);
  *piStack_34 = 0;
  iVar5 = (**(code **)(*param_1 + 0x18))(param_1, piStack_34, 0x10004);
  ...
  /* state 0x12238f2a */
  FUN_001230de(piVar2, iStack_2c, 1);
  uVar3 = (**(code **)(*piStack_30 + 0x35c))(piStack_30, iStack_2c,
                DAT_0001ffa8 + 0x1fc20, 7);
  FUN_001236e4(piStack_38);
  ...
  /* state -0x77aa0292 */
  iVar5 = FUN_001237cc(param_1);
  uStack_48 = 0x10004;
  if (iVar5 != 0) {
    uStack_48 = 0xffffffff;
  }
  return uStack_48;
}
```

The vtable call offset `0x35c` with a class argument and count `7` is `RegisterNatives`-shaped; `FUN_001237cc` is the second-stage registration/verification call. The class descriptor address is `DAT_0001ffa8 + 0x1fc20`, which lands in `.rodata` (`0x144698`–`0x181168`); its bytes are not plaintext. `FUN_0010f6a4` (see `03_string_decryption.md`) resolves class/method names by index at runtime.

### `.init_array` and load order

`analysis/evidence/libanort/elf_sections.txt`:

```
.init_array  addr=00140274 off=0013c274 size=00000010 flags=3
.fini_array  addr=0014026c off=0013c26c size=00000008 flags=3
```

Four 32-bit init entries. The stale build and current build share this size; the constructors themselves are in `_INIT_*` symbols and not individually analysed. No detection logic is expected in the constructors on the basis of their tiny size, but this is not proven by decompilation.

### Dependency on libanogs

`libanort_strings.tsv` contains:

```
0x143864  libanogs.so
0x1438a4  AnoSDKIoctl
0x1438e4  AnoSDKIoctlOld
```

`FUN_0011f6dc` is a `dlopen` / `dlsym` / `dladdr` resolver: it takes a struct, pulls a library-name string, opens it with `dlopen(name, 1)`, resolves two symbols via `dlsym`, and stores handles/resolved pointers and module base from `dladdr`. `FUN_0003e484` is a second `dlopen`/`dlsym` resolver. That the literal strings `libanogs.so`, `AnoSDKIoctl`, and `AnoSDKIoctlOld` are in `.rodata` and that the resolver machinery is present is proven; which exact call pairs the string names was not traced (the strings may be resolved by index). This matches the two-library handshake described by Lixense.

### Network endpoints present

```
0x1436e4  dl.castle.freefiremobile.com
0x143764  csoversea.stronghold.freefiremobile.com
0x1802ac  com.dts.freefireth
0x180b00  TSS_SDK_SIGDATA
```

These are official Free Fire endpoints and package identifiers embedded in the library; no private-server URLs are present in the extracted strings.

## What this proves

- `JNI_OnLoad` is the single exported init entry and returns JNI version `0x10004` or `-1`.
- It performs native registration with a 7-entry table.
- `libanort.so` contains `dlopen`/`dlsym`/`dladdr` machinery and references `libanogs.so`, `AnoSDKIoctl`, `AnoSDKIoctlOld`.
- `.init_array` holds 4 entries; the new bridge stubs are not automatic init constructors.

## What this does not prove

- The actual Java class/method names registered by `JNI_OnLoad`.
- The runtime ordering between `libanort` and `libanogs` loading.
- That `FUN_0011f6dc` is the exact site that resolves `AnoSDKIoctl` in this build.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0001fb48 0011f6dc
grep -n "libanogs.so\|AnoSDKIoctl\|freefiremobile\|com.dts" analysis/evidence/libanort/libanort_strings.tsv
```
