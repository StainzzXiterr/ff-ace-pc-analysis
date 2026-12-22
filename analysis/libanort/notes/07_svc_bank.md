# libanort.so — SVC Bank and Independent Report Path

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## What this note proves

Unlike `libanogs.so`, `libanort.so` carries a large raw SVC bank in `.text`. Ghidra's linear listing records **109** `svc 0x0` instructions; `AnortDeep` attributes **107** of them to **106** functions (two SVC sites fall outside the recovered function bodies). Almost all sit in one generated run from `FUN_0010a186` to `FUN_0010f686`, spaced by 0xDA bytes; four more are in `FUN_0001f7b8`, `FUN_00032f38` (×2), `FUN_00033184`, `FUN_000e237c`, `FUN_0012640c`, `FUN_00126534`. `libanort` also has an independent report path: `JNI_OnLoad` registration, outbound socket/sendto calls to the two embedded Free Fire endpoints, and local Unix-socket setup in `FUN_00124ed2` / `FUN_001256a8`. It does not just call into `libanogs`; it has its own native-to-Java bridge and its own network primitives. The endpoint strings being present does not prove which routine contacts them, and the exact URL-to-socket pairing was not traced at runtime; I report the presence of both.

## Worked example — `FUN_00124ed2` connects a local Unix-domain socket addressed by a path

`FUN_00124ed2` is the local-socket setup helper; it checks a filesystem path, builds an `AF_UNIX` address, and connects. Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt`:

```c
if (((param_2 == (char *)0x0) || (*param_2 == '\0')) || (iVar1 = access(param_2,0), iVar1 != 0)) {
  return (int *)0x0;
}
if (((param_2 != (char *)0x0) && (*param_2 != '\0')) &&
   (uVar2 = FUN_0011b94e(param_2), uVar2 < 0x6c)) {
```

Line 1 rejects a null, empty, or inaccessible path by returning `NULL` if `access(param_2, 0)` fails. Line 2 returns `0` on that failure branch. Line 3 re-checks the path is non-null and non-empty, and line 4 computes its length with `FUN_0011b94e` and requires it to be below `0x6c` (108) bytes, the size limit of the `sockaddr_un` buffer. In plain terms: only an existing path short enough to fit a Unix-domain socket address proceeds; the following code creates the socket with `FUN_001256a8(1,1,0)` (domain 1 = `AF_UNIX`, type 1 = `SOCK_STREAM`, protocol 0), copies the path into `sockaddr`, and calls `connect`.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Ghidra lists 109 SVC instructions in `libanort` | The raw supervisor-call surface is large and lives in this library, not in `libanogs`. | `anort_snap.txt` `SVC SITES: total svc instructions: 109`; `anort_deep.txt` `SVC BY FUNCTION (total=107)`. |
| 107 SVCs belong to 106 functions | Nearly every SVC sits inside a recovered function body and the densest run is a generated bank. | `FUN_00032f38 svc=2`, `FUN_0010a186 … FUN_0010f686` stride `0xDA` (`0x0010a238`, `0x0010a312`, `0x0010a3ec`, `0x0010a4c6`, …). |
| The dense bank starts with a byte-table accessor | The first function in the bank reads encoded bytes from two runtime-resolved tables. | `FUN_0010a186` decompile; calls `FUN_00128970()` / `FUN_0012897c()`. |
| Independent report path uses local and outbound sockets | The library has its own socket primitives beyond any callback into `libanogs`. | `FUN_00124ed2` local Unix socket; `FUN_001256a8` `socket @ 0x001256c6`; `sendto` in `FUN_001256fe` (`0x0012570e`), `FUN_000979ee` (`0x00097b3c`), `FUN_00097d2a` (`0x00097e60`, `0x00097fce`), `FUN_001494cc` (`0x001494fa`); `FUN_0014951e`/`FUN_001495e0`/`FUN_0014965c` (`0x00149536`, `0x00149608`, `0x00149684`); indirect `FUN_000c4890` (`0x000c4a0e`). |
| Embedded endpoints are official Free Fire hostnames | The two remote endpoints are plaintext in `.rodata`. | `0x1436e4 dl.castle.freefiremobile.com`; `0x143764 csoversea.stronghold.freefiremobile.com`. |
| A worker-thread primitive exists | One function spawns a background thread with an explicit stack size. | `FUN_001172d0` at `0x0011731e`; `pthread_create`. |

### Evidence — SVC listing and distribution

From `analysis/evidence/libanort/anort_snap.txt`:

```text
FUNCTION SYMBOLS:
  total function symbols: 2469
SVC SITES:
  total svc instructions: 109
STRINGS HIT:
  strings hit: 57
FUNCTIONS CONSUMING STRINGS: 14
```

First and last lines of the SVC list:

```text
0001f8bc   svc      0x0
00031daa   svc      0x0
00031dcc   svc      0x0
...
001262f0   svc      0x0
00126434   svc      0x0
0012655c   svc      0x0
```

From `analysis/evidence/libanort/anort_deep.txt`:

```text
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

The two SVCs in `FUN_00032f38` are adjacent (`0x00032f9c`, `0x0003314e` in `anort_snap.txt` — the snap lists both; the function span covers both or the attribution is approximate). The dense block starts at `0x0010a238` and steps by `0xDA`: `0x0010a238`, `0x0010a312`, `0x0010a3ec`, `0x0010a4c6`, … leaving no ambiguity that it is a generated bank.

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

It reads encoded bytes from two runtime-resolved tables, one byte at a time. The dense SVC bank immediately follows in address order. Combined with `FUN_000e237c` (64-region fill/dispatch) and the `kill(getpid(), 9)` pair in `FUN_0011a7c4` / `FUN_0011a870`, this reads as a VM/guard subsystem: encoded bytecode, raw syscall stubs, generated code pages, and self-termination on mismatch. That reading is an inference from structure; I did not recover the exact VM instruction mapping.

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

## What this note does not prove

- What each SVC stub does; the syscall numbers are runtime registers (the instruction listings show `svc 0x0` because the immediate is zero and the number is in `r7`).
- Which endpoint is used by which function.
- That the report path is independent at runtime rather than forwarding into `libanogs`; static primitives exist in both libraries.

## Reproduce

```bash
grep -n "SVC SITES\|total svc\|SVC BY FUNCTION\|svc=" analysis/evidence/libanort/anort_snap.txt analysis/evidence/libanort/anort_deep.txt
grep -n -- "-> socket \|-> connect \|-> sendto \|-> pthread_create " analysis/evidence/libanort/anort_deep.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0010a186 00124ed2 001256a8
```
