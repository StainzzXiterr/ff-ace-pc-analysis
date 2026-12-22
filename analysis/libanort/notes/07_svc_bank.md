# libanort.so — SVC Bank and Independent Report Path

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## Summary

Unlike `libanogs.so`, `libanort.so` carries a large raw SVC bank in `.text`. Ghidra's linear listing records **109** `svc 0x0` instructions; `AnortDeep` attributes **107** of them to **106** functions (two SVC sites fall outside the recovered function bodies). Almost all sit in one generated run from `FUN_0010a186` to `FUN_0010f686`, spaced by 0xDA bytes; four more are in `FUN_0001f7b8`, `FUN_00032f38` (×2), `FUN_00033184`, `FUN_000e237c`, `FUN_0012640c`, `FUN_00126534`.

`libanort` also has an independent report path: `JNI_OnLoad` registration, outbound socket/sendto calls to the two embedded Free Fire endpoints, and local Unix-socket setup in `FUN_00124ed2` / `FUN_001256a8`. It does not just call into `libanogs`; it has its own native-to-Java bridge and its own network primitives.

## Evidence

### SVC listing and distribution

From `analysis/evidence/libanort/anort_snap.txt`:

```
FUNCTION SYMBOLS:
  total function symbols: 2469
SVC SITES:
  total svc instructions: 109
STRINGS HIT:
  strings hit: 57
FUNCTIONS CONSUMING STRINGS: 14
```

First and last lines of the SVC list:

```
0001f8bc   svc      0x0
00031daa   svc      0x0
00031dcc   svc      0x0
...
001262f0   svc      0x0
00126434   svc      0x0
0012655c   svc      0x0
```

From `analysis/evidence/libanort/anort_deep.txt`:

```
SVC BY FUNCTION (total=107):
  00032f38   FUN_00032f38   svc=2
  0001f7b8   FUN_0001f7b8   svc=1
  00033184   FUN_00033184   svc=1
  000e237c   FUN_000e237c   svc=1
  0010a186   FUN_0010a186   svc=1
  0010a254   FUN_0010a254   svc=1
  ...
  0012640c   FUN_0012640c   svc=1
  00126534   FUN_00126534   svc=1
```

The two SVCs in `FUN_00032f38` are adjacent (`0x00032f9c`, `0x0003314e` in `anort_snap.txt`? Note: the snap lists `00032f9c` and `0003314e`; the function span covers both or the attribution is approximate). The dense block starts at `0x0010a238` and steps by `0xDA`: `0x0010a238`, `0x0010a312`, `0x0010a3ec`, `0x0010a4c6`, … leaving no ambiguity that it is a generated bank.

### Why the bank exists: generated guard/checksum layer

`FUN_0010a186(int index)` is the first function in the bank. Its decompile (`anort_key_clean.txt`) starts:

```c
byte * FUN_0010a186(int param_1)
{
  ...
  iVar3 = FUN_00128970();
  pbVar16 = (byte *)(iVar3 + param_1);
  iVar11 = param_1 + 1;
  iVar4 = FUN_0012897c();
  pcVar15 = (char *)(iVar4 + param_1);
  ...
}
```

It reads encoded bytes from two runtime-resolved tables, one byte at a time. The dense SVC bank immediately follows in address order. Combined with `FUN_000e237c` (64-region fill/dispatch) and the `kill(getpid(), 9)` pair in `FUN_0011a7c4` / `FUN_0011a870`, this reads as a VM/guard subsystem: encoded bytecode, raw syscall stubs, generated code pages, and self-termination on mismatch. That reading is an inference from structure; the exact VM instruction mapping was not recovered.

### Independent report path

`libanort` has its own JNI registration (`JNI_OnLoad` with 7-entry native table; see `02_init_flow.md`) and its own socket stack:

- `FUN_00124ed2` — local Unix-socket connect (`socket(1, 1, 0)`, address length check `< 0x6c`, `access` check). `socket` at `0x001256c6` (`FUN_001256a8`); `connect` at `FUN_00124ed2`.
- `FUN_000979ee` / `FUN_00097d2a` — `sendto` 3 call lines (`0x00097b3c`, `0x00097e60`, `0x00097fce`).
- `FUN_001494cc` / `FUN_0014951e` / `FUN_001495e0` / `FUN_0014965c` — additional `sendto` and `socket` call sites (`0x001494fa`, `0x00149536`, `0x00149608`, `0x00149684`).
- `FUN_001256fe` — `sendto` at `0x0012570e`.
- `FUN_000c4890` — indirect `sendto` (`0x000c4a0e bx r12`).
- Embedded endpoints: `dl.castle.freefiremobile.com` (`0x1436e4`), `csoversea.stronghold.freefiremobile.com` (`0x143764`).
- `TSS_SDK_SIGDATA` (`0x180b00`) and `libanort.so` (`0x1803ac`).

`pthread_create` in `FUN_001172d0` (`0x0011731e`) spawns a worker with an explicit stack size — the threading primitive for background reporting/watchdog work.

### What this does not establish

The endpoint strings being present does not prove which routine contacts them. The socket call sites are spread across several helper functions and the URL arguments may be selected from the indexed string table. We report the presence of both; the exact URL-to-socket pairing was not traced at runtime.

## What this proves

- `libanort` contains the raw SVC bank (109 Ghidra instructions; 107 in 106 functions).
- It has its own native JNI registration and its own socket/sendto/connect/pthread primitives.
- It embeds two official Free Fire endpoints and the `TSS_SDK_SIGDATA` marker.

## What this does not prove

- What each SVC stub does; the syscall numbers are runtime registers (the instruction listings show `svc 0x0` because the immediate is zero and the number is in `r7`).
- Which endpoint is used by which function.
- That the report path is independent at runtime rather than forwarding into `libanogs`; static primitives exist in both libraries.

## Reproduce

```bash
grep -n "SVC SITES\|total svc\|SVC BY FUNCTION\|svc=" analysis/evidence/libanort/anort_snap.txt analysis/evidence/libanort/anort_deep.txt
grep -n -- "-> socket \|-> connect \|-> sendto \|-> pthread_create " analysis/evidence/libanort/anort_deep.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0010a186 00124ed2 001256a8
```
