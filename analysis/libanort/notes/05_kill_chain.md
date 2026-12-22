# libanort.so — Kill Chain

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## What this note proves

`libanort.so` carries the companion killing surface to `libanogs.so`. In this build the `kill` import has **5 call lines** across three functions: `FUN_000a8fb4` with two calls (`0x000a9114`, `0x000a9232`) in a flattened wrapper that forwards a pid/signal pair; `FUN_0011a7c4` with one call (`0x0011a82e`) immediately after `mmap` and `getpid`, followed by `mprotect(..., 5)`; and `FUN_0011a870` with one call (`0x0011a8da`) with the same `mmap` / `getpid` / `mprotect` shape. Plus the PLT stub `kill@0x0014a470`. The repeated `mmap(RW) -> getpid -> kill -> mprotect(RX)` sequence in both `FUN_0011a7c4` and `FUN_0011a870` is self-modifying runtime code that ends in process death; this is the static form of the self-kill path Lixense proves on the mobile build.

## Worked example — `FUN_0011a7c4` maps a page, gets its pid, kills itself, then marks the page executable

`FUN_0011a7c4` is one of the two literal self-kill wrappers; `FUN_0011a870` repeats the same shape at `0x0011a870`. Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt`:

```c
__addr = mmap((void *)0x0,0x1000,3,0x22,-1,0);
__pid = getpid();
kill(__pid,9);
iVar6 = mprotect(__addr,0x1000,5);
```

Line 1 maps a fresh 4 KB page: address `NULL`, length `0x1000`, protection `3` (`PROT_READ|PROT_WRITE`), flags `0x22` (`MAP_PRIVATE|MAP_ANONYMOUS`), fd `-1`, offset `0`. Line 2 calls `getpid()` and stores the current process ID in `__pid`. Line 3 calls `kill(__pid, 9)`, sending `SIGKILL` to the process itself — an immediate termination, not a recoverable error return. Line 4 calls `mprotect` on the mapped page with protection `5` (`PROT_READ|PROT_EXEC`), the step that would mark the generated page executable if execution reached it. In plain terms: the flattened code sets up an executable-page sequence and self-kills; the decompile is flattened around the calls, but the call order and arguments are literal.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Five `kill` call lines across three functions | The kill surface is small and every real call site is attributable. | `FUN_000a8fb4` (`0x000a9114`, `0x000a9232`); `FUN_0011a7c4` (`0x0011a82e`); `FUN_0011a870` (`0x0011a8da`); PLT `kill@0x0014a470`. |
| Two wrappers do map → pid → kill → protect | Both self-kill wrappers share the same literal `mmap`/`getpid`/`kill`/`mprotect` shape. | `FUN_0011a7c4`, `FUN_0011a870`; `anort_key_clean.txt`. |
| A generic kill wrapper exists | `FUN_000a8fb4` forwards a caller-supplied pid/signal pair rather than hard-coding self-kill. | Two calls in `FUN_000a8fb4`; callers not traced. |
| `ptrace` is wrapped once | The library imports and wraps `ptrace` in a small helper. | `FUN_0012e2a2`; call `0x0012e2d2`; PLT `ptrace@0x0014a950`; duplicate stubs `0x0019d22c`/`0x0019d0e4`. |
| A fork/execv/_exit child path exists | The directory walker spawns a helper process and exits the child cleanly. | `FUN_001293cc`: `fork @ 0x0012960a`, `execv @ 0x0012963e`, `_exit @ 0x00129644`. |
| `prctl(PR_SET_DUMPABLE, 1)` is called | One function resets the process dumpable flag. | `FUN_00138ca4` at `0x00138cf8`: `prctl(4, 1, 0, 0, 0)`. |

### Evidence — kill call lines (`analysis/evidence/libanort/anort_deep.txt`)

```text
000a9114   blx 0x0014a470   -> kill      [in FUN_000a8fb4@000a8fb4]
000a9232   blx 0x0014a470   -> kill      [in FUN_000a8fb4@000a8fb4]
0011a82e   blx 0x0014a470   -> kill      [in FUN_0011a7c4@0011a7c4]
0011a8da   blx 0x0014a470   -> kill      [in FUN_0011a870@0011a870]
0014a478   ldr pc,[r12,#0xb0]! -> kill    [in kill@0014a470]
```

### `FUN_0011a7c4` / `FUN_0011a870` decompile

From `analysis/evidence/libanort/anort_key_clean.txt`, both functions share the sequence:

```c
__addr = mmap((void *)0x0, 0x1000, 3, 0x22, -1, 0);   /* PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS */
...
__pid = getpid();
kill(__pid, 9);
...
iVar6 = mprotect(__addr, 0x1000, 5);                    /* PROT_READ|PROT_EXEC */
```

The decompile is flattened around these calls, but the call order and arguments are literal: `mmap` length `0x1000`, prot `3`, flags `0x22`; `getpid()`; `kill(pid, 9)`; `mprotect(addr, 0x1000, 5)`. The `kill` signal 9 (`SIGKILL`) is direct evidence that at least one path is an immediate process termination, not a recoverable error return.

### `FUN_000a8fb4` kill wrapper

`FUN_000a8fb4` takes `(__pid_t param_1, int param_2)` and on live branches calls `kill(_Stack_50, iStack_4c)` then returns the result; a second flattened branch calls `kill` again with the same locals. It is a generic signal-sending wrapper rather than a hard-coded self-kill; I did not trace callers in this pass.

### ptrace / debugger detection

`FUN_0012e2a2` (Ghidra `0x0012e2a2`) wraps the raw `ptrace` call:

```c
void FUN_0012e2a2(__ptrace_request *param_1)
{
  __ptrace_request _Var1;
  iVar2 = param_1[0x2e] + param_1[0xd];
  _Var1 = ptrace(*param_1, param_1[1], param_1[2], param_1[3],
                 *(undefined4 *)(param_1[0x2e] + param_1[0xd]),
                 *(undefined4 *)(iVar2 + 4), ...);
  *param_1 = _Var1;
  return;
}
```

The single call line is `0012e2d2 blx 0x0014a950 -> ptrace [in FUN_0012e2a2]`; the PLT entry is `ptrace@0x0014a950` (`0x0014a958 ldr pc,[r12,#0xd08]!`). The stub at `0x0019d22c` is an exported/resolved duplicate; `0x0019d0e4` is the matching `kill` duplicate.

### fork / execv / _exit path

`FUN_001293cc` contains:

```text
0012960a   blx 0x0014a8c0   -> fork   [in FUN_001293cc]
0012963e   blx 0x0014a8d0   -> execv  [in FUN_001293cc]
00129644   blx 0x0014a8e0   -> _exit  [in FUN_001293cc]
```

The decompile shows the surrounding directory walk (`opendir`, `readdir`, `access`, `FUN_001120c0`) and a `fork` child that `execv`s a helper and `_exit`s. This is a subprocess spawn path; the exact helper path is resolved from the indexed string table (`FUN_0010f6a4`) and is not decoded.

### Other process-control imports

From `anort_deep.txt` and `anort_dynsym.txt`:

- `prctl` — single call in `FUN_00138ca4` at `0x00138cf8`; the decompile shows `prctl(4, 1, 0, 0, 0)` (`PR_SET_DUMPABLE`, 1).
- `mprotect` — call lines in `FUN_000a9282` (`0x000a948a`, a page-protection helper over a table of ranges), `FUN_0011a7c4`, `FUN_0011a870`, `FUN_0011c9b0` (`0x0011ca00`), `FUN_0011ad98` (`0x00149fd6` residual), plus PLT `0x0014a480`.
- `sigaction` — 2 calls in `FUN_0009142e` (`0x00091af6`, `0x00091cba`).
- `pthread_create` — `FUN_001172d0` (`0x0011731e`) with `pthread_attr_setstacksize`.
- `getpid` — 10+ functions (`FUN_0003f57c`, `FUN_000667be`, `FUN_000b89dc`, `FUN_000c9fb4`, `FUN_00117484`, `FUN_0011a7c4`, `FUN_0011a870`, …).
- `cacheflush` — 6 call lines (`FUN_0002ab18`, `FUN_0002bc18`, `FUN_000992d8`, `FUN_000e305c` twice, plus one outside a function).
- `sendto` — 7 call lines; `socket` — 5.

## What this note does not prove

- The caller and trigger condition for `FUN_0011a7c4` / `FUN_0011a870` at runtime.
- The exact ptrace request numbers and failure handling.
- That `prctl(PR_SET_DUMPABLE, 1)` is defensive vs. telemetry-related; it is a state change, not a detector by itself.

## Reproduce

```bash
grep -n -- "-> kill \|-> ptrace \|-> fork \|-> execv \|-> _exit \|-> prctl \|-> mprotect " analysis/evidence/libanort/anort_deep.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0011a7c4 0011a870 0012e2a2 000a8fb4 001293cc 000a9282
```
