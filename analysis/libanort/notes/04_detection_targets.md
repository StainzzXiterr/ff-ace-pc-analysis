# libanort.so — Detection Targets

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## What this note proves

Because `libanort`'s string table is indexed/obfuscated, the detection inventory comes from **imports, call sites, and structural behaviour** rather than plaintext keywords. The library is a process/filesystem/network watcher for the Free Fire package and for the companion `libanogs.so` library. Concretely, its static targets are process and `/proc` state (`getpid`, `gettid`, `access`, `stat`, `fstat`, `readlink`, `opendir`/`readdir`/`closedir`, `open`/`__openat_2`, `fopen`/`fread`, with `FUN_0001f7b8` reading a `/proc`-style path and parsing a numeric value with `sscanf`); files under the game's data directories (`fopen`/`fread` paths in `FUN_000c2750`, `FUN_0006e6dc`, `FUN_00050c1c` and `fstat` in `FUN_000742c4`, `FUN_00074a3e`, `FUN_000773c6`); the companion ACE library (literal `libanogs.so`, plus `AnoSDKIoctl` / `AnoSDKIoctlOld`, with `dlopen`/`dlsym`/`dladdr` resolvers in `FUN_0011f6dc` and `FUN_0003e484`); package identity (`com.dts.freefireth` at `0x1802ac`, `TSS_SDK_SIGDATA` at `0x180b00`); the official endpoints (`dl.castle.freefiremobile.com`, `csoversea.stronghold.freefiremobile.com`) with `socket`/`connect`/`sendto` call sites; and a 16-byte hex constant (`496f2b4b36fd098230244139b444d4ae` at `0x1436a4` and `0x17ff54`) whose role I did not prove and which I list only as a static artifact, not a credential.

## Worked example — `FUN_0001f7b8` reads a procfs line and parses it with an indexed format

`FUN_0001f7b8` (Ghidra `0x0001f7b8`, RVA `0xf7b8`) is the procfs-reading routine that pulls a path string, matches indexed keywords, and parses a numeric field. Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt`:

```c
iVar2 = FUN_0010f6a4(0x2e9f);
...
pcVar3 = (char *)FUN_0010f6a4(0x2eaf);
sscanf(local_118, pcVar3, &local_11c);
```

Line 1 resolves string ID `0x2e9f` through the indexed accessor, one of the three keyword constants the function compares the trimmed line against. Line 2 is an omitted intermediate branch. Line 3 resolves string ID `0x2eaf`, the `sscanf` format string. Line 4 parses the buffered line `local_118` using that indexed format and stores the integer in `local_11c`. In plain terms: read a `/proc`-style text line, compare it against obfuscated keywords, and if it looks like the expected field, extract its numeric value. The function also calls `software_interrupt(0)` on one match branch (`FUN_00120da0(...) != 0`) and stores the parsed integer through `FUN_00138dd4`.

## Findings

| Finding | One-sentence lead-in | Evidence |
|---|---|---|
| Process and `/proc` inspection exists | The library imports and calls the usual process-inspection primitives and has a dedicated procfs parser. | `FUN_0001f7b8`; `access`/`stat` in `FUN_00035900` (`0x00035bae`, `0x00035c02`, `0x00035cbe`, `0x0003619e`); `readlink` in `FUN_0006386a` (`0x00063d2e`) and `FUN_0006dfce` (`0x0006e308`, `0x0006e55a`). |
| Directory walking is bounded | A directory walker enumerates entries up to 10,000 iterations and spawns a child process. | `FUN_001293cc`: `opendir`, `readdir` bound 10,000, `access`, `stat` via `FUN_001120c0`, `fork @ 0x0012960a`, `execv @ 0x0012963e`, `_exit @ 0x00129644`. |
| File reads cover game data paths | Several functions open and read files, and several stat paths, matching file-integrity work. | `fopen`/`fread` in `FUN_000c2750` (`0x000c286a`, `0x000c2910`, `0x000c2ad6`, `0x000c2b14`) and `FUN_0006e6dc` (`0x0006f0de`, `0x0006eb42`); `fstat` in `FUN_000742c4` (`0x000744a2`, `0x0007467c`), `FUN_00074a3e` (`0x00074f04`), `FUN_000773c6` (`0x00077894`); `stat` twice in `FUN_00050c1c`. |
| Companion-library resolution is present | `dlopen`/`dlsym`/`dladdr` resolvers and the companion library names are in the binary. | `FUN_0011f6dc`, `FUN_0003e484` (`0x0003ec58 dlopen`, `0x0003e69a dlsym`), `dladdr` in `FUN_00385850`/`FUN_003869a0`; strings `libanogs.so` at `0x143864`, `AnoSDKIoctl` at `0x1438a4`, `AnoSDKIoctlOld` at `0x1438e4`, `libanort.so` at `0x1803ac`. |
| Network primitives include a local Unix socket | One routine connects to a path-addressed local socket; others have outbound `sendto` and `socket` calls. | `FUN_00124ed2` `access` + `connect` path-addressed; `socket` in `FUN_001256a8` (`0x001256c6`), `sendto` in `FUN_001256fe` (`0x0012570e`), `FUN_000979ee` (`0x00097b3c`), `FUN_00097d2a` (`0x00097e60`, `0x00097fce`), `FUN_001494cc` (`0x001494fa`). |
| Official endpoints and package strings are plaintext | The two Free Fire hostnames and package identity ship in the clear. | `0x1436e4 dl.castle.freefiremobile.com`, `0x143764 csoversea.stronghold.freefiremobile.com`, `0x1802ac com.dts.freefireth`; constant `496f2b4b36fd098230244139b444d4ae` at `0x1436a4` and `0x17ff54`. |

### Evidence — process / procfs inspection

`FUN_0001f7b8` (Ghidra `0x0001f7b8`, rva `0xf7b8`) reads a path string via `FUN_0011ba28(local_118, iVar2, 0xff)`, compares the trimmed line against three indexed constants (`0x2e9f`, `0x2e90`, `0x2ec1`), calls `software_interrupt(0)` on one match branch (`FUN_00120da0(...) != 0`), and otherwise parses an integer (`sscanf(local_118, FUN_0010f6a4(0x2eaf), &local_11c)`) and stores it through `FUN_00138dd4`. The shape is a `/proc/<pid>/...` line parser (status/stat/task style), though the exact path is in the indexed table and not decoded here.

Call-line evidence from `analysis/evidence/libanort/anort_deep.txt`:

```text
00035bae, 00035c02   access   [in FUN_00035900]
00035cbe, 0003619e   stat     [in FUN_00035900]
00063d2e             readlink [in FUN_0006386a]
00064724             access   [in FUN_000644dc]
0006e308, 0006e55a   readlink [in FUN_0006dfce]
0006eb42             fread    [in FUN_0006e6dc]
0006f0de             fopen    [in FUN_0006e6dc]
0006fc66, 0006fcde   open     [in FUN_0006fb5c]
000744a2, 0007467c   fstat    [in FUN_000742c4]
00074f04             fstat    [in FUN_00074a3e]
00077894             fstat    [in FUN_000773c6]
001120d6             stat     [in FUN_001120c0]
001158d8..00115904   strstr   [in FUN_0011575c]
001169de, 00116a1e   munmap/mmap [in FUN_001169ce / FUN_001169e6]
```

`FUN_001293cc` walks a directory (`opendir`, `readdir`, up to `10000` iterations), builds candidate paths through indexed formats, calls `access` and `FUN_001120c0` (which calls `stat`), and spawns a child (`fork` @ `0x0012960a`, `execv` @ `0x0012963e`, `_exit` @ `0x00129644`). The hard iteration bound of 10,000 is a classic directory-walk guard.

### Evidence — file reads (`fopen` / `fread`)

`FUN_000c2750` (Ghidra `0x000c2750`) is a `fopen` wrapper; the call lines show two `fopen` calls (`0x000c286a`, `0x000c2910`) and two `fread` calls (`0x000c2ad6`, `0x000c2b14`). `FUN_0006e6dc` also calls `fopen` and `fread` (`0x0006f0de`, `0x0006eb42`), walking filesystem state. `FUN_00050c1c` calls `stat` twice. These are the file-integrity/read surfaces Lixense's mobile analysis associates with APK/ELF checksumming.

### Evidence — companion-library resolution

From `libanort_strings.tsv`:

```text
0x143864  libanogs.so
0x1438a4  AnoSDKIoctl
0x1438e4  AnoSDKIoctlOld
0x1803ac  libanort.so
0x180b00  TSS_SDK_SIGDATA
```

`FUN_0011f6dc` (Ghidra `0x0011f6dc`) is a resolver:

```c
if (((pcVar2 != (char *)0x0) && (*pcVar2 != '\0')) && (iVar3 = dlopen(pcVar2,1), iVar3 != 0)) {
  ...
  uVar5 = dlsym(iVar3,pcVar4);
  *(undefined4 *)(param_1 + 0x18) = uVar5;
  ...
  uVar1 = dlsym(iVar3,pcVar4);
  *(undefined4 *)(param_1 + 0x1c) = uVar1;
  *(int *)(param_1 + 0x14) = iVar3;
  iVar3 = dladdr(*(undefined4 *)(param_1 + 0x18),auStack_28);
  *(undefined4 *)(param_1 + 0x20) = local_24;
}
```

Call lines: `0003e69a dlsym`, `0003ec58 dlopen` in `FUN_0003e484`; `dladdr` in `FUN_00385850`, `FUN_003869a0`; `dlopen` in `FUN_003869a0` (from `anort_deep.txt`). `FUN_001172d0` starts a worker thread with `pthread_create` and an explicit stack size parameter.

### Evidence — network endpoints and sockets

Strings:

```text
0x1436e4  dl.castle.freefiremobile.com
0x143764  csoversea.stronghold.freefiremobile.com
```

Socket call sites (`anort_deep.txt`):

```text
001256c6  socket   [in FUN_001256a8]
0012570e  sendto   [in FUN_001256fe]
00097b3c  sendto   [in FUN_000979ee]
00097e60, 00097fce sendto [in FUN_00097d2a]
001494fa  sendto   [in FUN_001494cc]
00149536, 00149608, 00149684 socket [in FUN_0014951e, FUN_001495e0, FUN_0014965c]
00124ed2  FUN_00124ed2  -> access + FUN_0011b94e + connect (path-addressed socket)
```

`FUN_00124ed2` accepts a path string, verifies it with `access(path, F_OK)`, checks length `< 0x6c`, creates a socket via `FUN_001256a8(1,1,0)` (domain 1 = `AF_UNIX`, type 1 = `SOCK_STREAM`, protocol 0), copies it into `sockaddr` and calls `connect`. That is a local Unix-domain socket path, not a remote endpoint; the remote domains are used by other routines.

### Evidence — string-constant fingerprint

`496f2b4b36fd098230244139b444d4ae` appears twice (`.rodata` `0x1436a4` and `0x17ff54`). `com.dts.freefireth` appears at `0x1802ac`. I did not recover either the use or the derivation of the hex constant.

## What this note does not prove

- Which exact files are opened/read/checksummed on a live run.
- The concrete detection keywords (instrumentation-framework, root, and code-modification library paths) — they are in the indexed string table and were not decoded.
- That `FUN_0011f6dc` resolves `AnoSDKIoctl` specifically (the strings are present; call pairing is unproven).

## Reproduce

```bash
grep -n "fopen\|strstr\|readlink\|stat\|sendto\|socket\|dlopen\|dlsym" analysis/evidence/libanort/anort_deep.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0011f6dc 00124ed2 001256a8 0003e484
```
