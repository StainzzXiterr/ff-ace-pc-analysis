# libanort.so — Init Flow

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## What this note proves

`libanort.so` is loaded early and exposes `JNI_OnLoad` at ELF value `0xfb49` (Ghidra `0x0001fb48`, RVA `0xfb48`). The static init chain is: `.init_array` (16 bytes, 4 entries) runs before `JNI_OnLoad`; `JNI_OnLoad` retrieves `JNIEnv`, calls `FUN_00117680(DAT_0001ffac + 0x1fdd0)` (a flattened setup/helper chain), obtains/creates the class via a `(*env)->FindClass`-shaped vtable call at offset `0x18` with `0x10004` (JNI version 1.4), then calls `FUN_000c6a64()`, `FUN_00123276()`, `FUN_001230de(..., 1)`, and finally registers 7 native methods via `FUN_001237cc(env)`. On success it returns `0x10004`; on failure it returns `0xffffffff`. The function is control-flow flattened over a 32-bit state (`iStack_3c` constants `0xe20705f8`, `-0xceb4681`, `0x25c4803b`, `0x12238f2a`, `-0x77aa0292`, …), and the class and method name strings come from the obfuscated string table (`FUN_0010f6a4`), so no plaintext Java class name appears in the decompile.

## Worked example — `JNI_OnLoad` walks a flattened state machine into registration

`JNI_OnLoad` at Ghidra `0x0001fb48` is the sole exported init entry of `libanort.so`. Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt`:

```c
iVar5 = (**(code **)(*param_1 + 0x18))(param_1, piStack_34, 0x10004);
...
iVar5 = FUN_001237cc(param_1);
uStack_48 = 0x10004;
if (iVar5 != 0) {
```

Line 1 calls the `JNIEnv` vtable function at offset `0x18` (the `FindClass`/version-check shape) with `0x10004` and stores the result in `iVar5`. Line 2 calls `FUN_001237cc(param_1)`, the second-stage registration/verification helper that performs the 7-entry native registration. Line 3 pre-loads the success return value `0x10004`, the JNI 1.4 version constant. Line 4 tests the registration helper's return; if it is non-zero the fall-through sets the return to `0xffffffff`. In plain terms: check the environment, register native methods, return the JNI version on success or `-1` on failure.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Single exported init entry | `JNI_OnLoad` is the only exported init entry and returns `0x10004` or `-1`. | Ghidra `0x0001fb48`, RVA `0xfb48`, 1128 bytes. |
| Native registration uses a 7-entry table | The vtable call at offset `0x35c` carries a count of 7. | `(**(code **)(*piStack_30 + 0x35c))(piStack_30, iStack_2c, DAT_0001ffa8 + 0x1fc20, 7)`. |
| Descriptor bytes are not plaintext | The class descriptor pointer lands in `.rodata` but resolves through the indexed layer. | `DAT_0001ffa8 + 0x1fc20` lands in `.rodata` (`0x144698`–`0x181168`); resolved by `FUN_0010f6a4`. |
| Four init-array entries | `.init_array` holds four 32-bit constructors before `JNI_OnLoad`. | `.init_array addr=00140274 off=0013c274 size=00000010 flags=3`. |
| Resolver machinery references `libanogs.so` | Plaintext companion-library names and resolver calls are present, though exact pairing is unproven. | `FUN_0011f6dc` `dlopen`/`dlsym`/`dladdr`; `FUN_0003e484` second resolver; strings `libanogs.so` at `0x143864`, `AnoSDKIoctl` at `0x1438a4`, `AnoSDKIoctlOld` at `0x1438e4`. |
| Official endpoints and package strings are embedded | The embedded endpoints are official Free Fire domains; no private-server URLs are present. | `0x1436e4 dl.castle.freefiremobile.com`, `0x143764 csoversea.stronghold.freefiremobile.com`, `0x1802ac com.dts.freefireth`, `0x180b00 TSS_SDK_SIGDATA`. |

### Evidence — `JNI_OnLoad` (Ghidra `0x0001fb48`)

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

### Evidence — `.init_array` and load order

`analysis/evidence/libanort/elf_sections.txt`:

```text
.init_array  addr=00140274 off=0013c274 size=00000010 flags=3
.fini_array  addr=0014026c off=0013c26c size=00000008 flags=3
```

Four 32-bit init entries. The stale build and current build share this size; the constructors themselves are in `_INIT_*` symbols and I did not analyse them individually. No detection logic is expected in the constructors on the basis of their tiny size, but I did not prove that by decompilation.

### Evidence — dependency on libanogs

`libanort_strings.tsv` contains:

```text
0x143864  libanogs.so
0x1438a4  AnoSDKIoctl
0x1438e4  AnoSDKIoctlOld
```

`FUN_0011f6dc` is a `dlopen` / `dlsym` / `dladdr` resolver: it takes a struct, pulls a library-name string, opens it with `dlopen(name, 1)`, resolves two symbols via `dlsym`, and stores handles/resolved pointers and module base from `dladdr`. `FUN_0003e484` is a second `dlopen`/`dlsym` resolver. The literal strings `libanogs.so`, `AnoSDKIoctl`, and `AnoSDKIoctlOld` are in `.rodata` and the resolver machinery is present; I did not trace which exact call pairs the string names (the strings may be resolved by index). This matches the two-library handshake Lixense describes.

### Evidence — network endpoints present

```text
0x1436e4  dl.castle.freefiremobile.com
0x143764  csoversea.stronghold.freefiremobile.com
0x1802ac  com.dts.freefireth
0x180b00  TSS_SDK_SIGDATA
```

These are official Free Fire endpoints and package identifiers embedded in the library; no private-server URLs are present in the extracted strings.

## What this note does not prove

- The actual Java class/method names registered by `JNI_OnLoad`.
- The runtime ordering between `libanort` and `libanogs` loading.
- That `FUN_0011f6dc` is the exact site that resolves `AnoSDKIoctl` in this build.

## Reproduce

```bash
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0001fb48 0011f6dc
grep -n "libanogs.so\|AnoSDKIoctl\|freefiremobile\|com.dts" analysis/evidence/libanort/libanort_strings.tsv
```
