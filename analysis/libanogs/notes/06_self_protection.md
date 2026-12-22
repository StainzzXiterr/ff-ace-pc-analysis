# libanogs.so — Self-Protection

Source of truth: `analysis/libanogs/IDENTITY.txt` (md5 `9c191a8d3e38e8e49245db0529411378`).

## What this note proves

Self-protection in `libanogs.so` appears in four static layers: control-flow flattening and opaque predicates throughout every inspected non-trivial function; code-integrity checks over mapped module segments through `FUN_0024267c` -> `FUN_00241b44` and three checksum helpers; anti-debug and process-control imports (`ptrace`, `prctl`, `getpid`, `gettid`, `cacheflush`, `mprotect`); and build-specific `.data` state, where the current build differs from the stale local copy in exactly 259 bytes of `.data`, including a `#T#E#R#S#I#G#START#` marker and a 4-byte token at `0x39ee28`. The library does not store its detection lists as plain code flow; the flattening and indexed string helpers make direct static reconstruction of every decision branch expensive.

## Worked example — `AnoSDKInit` hides its real control flow behind an opaque predicate

`AnoSDKInit` is the exported boot gate at Ghidra `0x000f6e04` (RVA `0xe6e04`); its body is a flattened state machine, and this is the kind of arithmetic noise that fills it. Four decompiled lines from `analysis/evidence/libanogs/anogs_exports_decomp.txt`:

```c
*puStack_38 = 0x89f4;
uVar2 = *puStack_38;
*puStack_34 = 0x3507;
uStack_40 = 0x3b3e5711;
```

Line 1 stores the constant `0x89f4` into the stack slot `puStack_38`. Line 2 loads that same value back into `uVar2`. Line 3 stores the constant `0x3507` into the adjacent slot `puStack_34`. Line 4 writes the state constant `0x3b3e5711` into `uStack_40`. The following `if` in the decompile combines `uVar2` and `uVar3` through `(uVar2 & ~uVar3) + (uVar3 | ~uVar2) + (uVar2 & uVar3) + 1` and compares the result with `(uVar2 & uVar3)`; mathematically that expression cannot equal the right side, so the branch is an opaque predicate that always resolves the same way. In plain terms: the constants look like decisions, but they only shuffle the state machine and hide where the real calls are.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| The library can map and checksum other modules | The integrity path maps a target module segment and hashes a range with one of three distinct routines. | `FUN_0024267c` at Ghidra `0x0024267c`; `FUN_00241b44` at Ghidra `0x00241b44`; helpers `FUN_002143b0`, `FUN_00219a88`, `FUN_0021c998`. |
| Failure classes are named in plaintext | The reason strings name inline-hook opcode and MRPCS data mismatches. | `inline_hook_opcode_dismatch @ 0x0025c378`, `inline_hook_opcode_dismatch @ 0x0025c390`, `ms_hook_opcode @ 0x0025c404`, `ms_set_inlie_hook @ 0x0025c314`, `mrpcs_data_crc_error @ 0x0025be74`, `mrpcs_common_data_not_match! @ 0x0025c6d4`, `mrpcs_single_data_not_match! @ 0x0025c684`. |
| The inspected surface is flattened | Every inspected export and string consumer uses 32-bit state keys and opaque predicates. | `AnoSDKGetReportData`, `AnoSDKInit`, `FUN_000ebc9c`, `FUN_000f0d0c`, `FUN_00241b44`, `FUN_0024267c`, `FUN_0025bc4c`. |
| Process-inspection imports are present and called | The import list and call counts show anti-debug and memory-protection support. | `ptrace` 19 call lines across 11 functions, PLT `0x003a8f60`; `prctl` 12; `getpid` 28; `gettid` 8; `mprotect` 21; `mmap` 10; `cacheflush` 14; `fork` 2; `popen` 2; `openlog` 2; `dladdr` 12; `__system_property_get` 2. |
| `.text` matches the stale build and `.data` moved | The current build's code is identical to the stale local copy; only 259 `.data` bytes differ. | Stale md5 `9647b8b5206abf22f5f797b3fc26df3f`; ranges `0x39ee28-0x39ee2b`, `0x39f150-0x39f1df`, `0x39f1e1-0x39f24f`; marker at `0x39ee08`; token `0x6aa04d81` -> `0x6b09142f`; rotated block near `0x39f150`. |
| Signature marker shares the `.data` page | The `TSS_SDK_SIGDATA` marker lives in the same writable data region as the build delta. | `TSS_SDK_SIGDATA` at VA `0x39f100`; `FUN_000f0d0c` passes it through the signature-intake path. |

### Evidence — code-integrity dispatch

`FUN_0024267c` (Ghidra `0x0024267c`, RVA `0x23267c`) switches on `*(int *)(param_1 + 0x28)` and calls `FUN_00241b44` for several cases, with different flag combinations (`0,0`, `1,0`, `0,1`, `1,1`). `FUN_00241b44` (Ghidra `0x00241b44`, RVA `0x231b44`) maps a module segment and computes one of three checksums over a range at `local_10 + offset` with length `*(param_1 + 0x3c)`:

```c
local_33 = FUN_002564fc(uVar1,&local_10,0xffffffff,*(undefined4 *)(param_1 + 0x2c),0);
local_33 = FUN_00256374(uVar1,&local_10,*(undefined4 *)(param_1 + 0x2c),
                        *(undefined4 *)(param_1 + 0x30));
...
uVar1 = FUN_002143b0(local_10 + *(int *)(param_1 + 0x38), *(undefined4 *)(param_1 + 0x3c) ...);
*param_2 = uVar1;
uVar1 = FUN_00219a88(local_10 + *(int *)(param_1 + 0x38), *(undefined4 *)(param_1 + 0x3c) ...);
*param_2 = uVar1;
uVar1 = FUN_0021c998(local_10 + *(int *)(param_1 + 0x38), *(undefined4 *)(param_1 + 0x3c));
```

Reason strings in `FUN_0025bc4c` name the failure classes: `inline_hook_opcode_dismatch @ 0x0025c378`, `inline_hook_opcode_dismatch @ 0x0025c390`, `ms_hook_opcode @ 0x0025c404`, `ms_set_inlie_hook @ 0x0025c314`, `mrpcs_data_crc_error @ 0x0025be74`, `mrpcs_common_data_not_match! @ 0x0025c6d4`, and `mrpcs_single_data_not_match! @ 0x0025c684`.

### Evidence — anti-debug and memory-protection imports

From `analysis/evidence/libanogs/anogs_snap.txt`:

| Import or family | Count and locations | What it does here |
|---|---|---|
| `ptrace` | 19 call lines, 11 distinct functions, PLT `0x003a8f60` | Debugger-tracing checks. |
| `prctl` | 12 call sites | Process attribute changes. |
| `getpid` / `gettid` | 28 / 8 call sites | Self-identity and self-kill targeting. |
| `mprotect` / `mmap` / `cacheflush` | 21 / 10 / 14 | Memory mapping, protections, and cache maintenance. |
| `fork` / `popen` / `openlog` | 2 / 2 / 2 | Child-process and logging paths. |
| `dladdr` / `__system_property_get` | 12 / 2 | Runtime symbol/module lookup and property reads. |
| `open`/`openat`/`__open_2`/`__openat_2`/`readlink`/`opendir`/`readdir` | present | Filesystem inspection. |

I make no claim about which of these are anti-debug versus ordinary runtime support; the count and the functions are the evidence.

### Evidence — build delta in `.data`

Current `libanogs.so` versus the stale local copy (`OpenBrMods-main\RE\anogs\libanogs.so`, md5 `9647b8b5206abf22f5f797b3fc26df3f`):

- byte-identical except 259 bytes in `.data`;
- ranges: `0x39ee28-0x39ee2b` (4 bytes), `0x39f150-0x39f1df` (144 bytes), `0x39f1e1-0x39f24f` (111 bytes);
- `#T#E#R#S#I#G#START#` marker at `0x39ee08`;
- 4-byte token at `0x39ee28`: `0x6aa04d81` in the stale copy -> `0x6b09142f` in the current copy;
- roughly `0x110` bytes at `0x39f150` rotated (rotation direction not inferred).

Because `.text`, `.rodata`, and the dynamic table are identical, the saved Ghidra analysis of the stale copy applies to this build's code. The `.data` delta is a build/state token, not a code change; I did not prove its exact role.

`TSS_SDK_SIGDATA` is at VA `0x39f100` (file offset `0x397100` region). The `.data` page containing both the delta and this symbol is read at runtime; Ghidra's decompile of `FUN_000f0d0c` passes `TSS_SDK_SIGDATA` through the signature-intake path (string at `0x39f100`; see `04_detection_targets.md`).

## What this note does not prove

- The exact trigger conditions for each anti-debug branch.
- The meaning of the `.data` token and rotation.
- Runtime efficacy of any integrity check on the PC emulator's translation layer.

## Reproduce

Compare current versus stale:

```powershell
# from a folder containing libanogs.so and the stale copy
python -c "a=open('libanogs.so','rb').read(); b=open('stale_libanogs.so','rb').read(); print(len(a),len(b)); print(sum(x!=y for x,y in zip(a,b))); print([hex(i) for i,(x,y) in enumerate(zip(a,b)) if x!=y][:10])"
```

Decompile:

```bash
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 00241b44 0024267c 000f6e04 000ebc9c
```
