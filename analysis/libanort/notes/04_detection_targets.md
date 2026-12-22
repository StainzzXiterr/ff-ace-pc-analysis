# libanort.so — Detection Targets

Source of truth: `analysis/libanort/IDENTITY.txt` (md5 `38c25224cae58ea54a7f6f3fee53a7f5`).

## Summary

Because `libanort`'s string table is indexed/obfuscated, the detection inventory comes from **imports, call sites, and structural behaviour** rather than plaintext keywords. The library is a process/filesystem/network watcher for the Free Fire package and for the companion `libanogs.so` library. Concrete static targets:

- **Process and `/proc` state** — `getpid`, `gettid`, `access`, `stat`, `fstat`, `readlink`, `opendir`/`readdir`/`closedir`, `open`/`__openat_2`, `fopen`/`fread`. `FUN_0001f7b8` reads a `/proc`-style path and parses a numeric value with `sscanf`, then feeds it to `FUN_00138dd4`.
- **Files under the game's data directories** — `fopen`/`fread` paths in `FUN_000c2750`, `FUN_0006e6dc`, `FUN_00050c1c` and `fstat` in `FUN_000742c4`, `FUN_00074a3e`, `FUN_000773c6`.
- **The companion ACE library** — literal `libanogs.so`, plus `AnoSDKIoctl` / `AnoSDKIoctlOld`, with `dlopen`/`dlsym`/`dladdr` resolvers in `FUN_0011f6dc` and `FUN_0003e484`.
- **Package identity** — `com.dts.freefireth` at `0x1802ac`; `TSS_SDK_SIGDATA` at `0x180b00`.
- **Official endpoints** — `dl.castle.freefiremobile.com`, `csoversea.stronghold.freefiremobile.com`; `socket`/`connect`/`sendto` call sites.
- **A 16-byte hex constant** — `496f2b4b36fd098230244139b444d4ae` at `0x1436a4` and `0x17ff54`. Its role is not proven; it is listed as a static artifact, not treated as a credential.

## Evidence

### Process / procfs inspection

`FUN_0001f7b8` (Ghidra `0x0001f7b8`, rva `0xf7b8`) reads a path string via `FUN_0011ba28(local_118, iVar2, 0xff)`, compares the trimmed line against three indexed constants (`0x2e9f`, `0x2e90`, `0x2ec1`), calls `software_interrupt(0)` on one match branch (`FUN_00120da0(...) != 0`), and otherwise parses an integer (`sscanf(local_118, FUN_0010f6a4(0x2eaf), &local_11c)`) and stores it through `FUN_00138dd4`. The shape is a `/proc/<pid>/...` line parser (status/stat/task style), though the exact path is in the indexed table and not decoded here.

Call-line evidence from `analysis/evidence/libanort/anort_deep.txt`:

```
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

### File reads — `fopen` / `fread`

`FUN_000c2750` (Ghidra `0x000c2750`) is a `fopen` wrapper; the call lines show two `fopen` calls (`0x000c286a`, `0x000c2910`) and two `fread` calls (`0x000c2ad6`, `0x000c2b14`). `FUN_0006e6dc` also calls `fopen` and `fread` (`0x0006f0de`, `0x0006eb42`), walking filesystem state. `FUN_00050c1c` calls `stat` twice. These are the file-integrity/read surfaces that Lixense's mobile analysis associates with APK/ELF checksumming.

### Companion-library resolution

From `libanort_strings.tsv`:

```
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

### Network endpoints and sockets

Strings:

```
0x1436e4  dl.castle.freefiremobile.com
0x143764  csoversea.stronghold.freefiremobile.com
```

Socket call sites (`anort_deep.txt`):

```
001256c6  socket   [in FUN_001256a8]
0012570e  sendto   [in FUN_001256fe]
00097b3c  sendto   [in FUN_000979ee]
00097e60, 00097fce sendto [in FUN_00097d2a]
001494fa  sendto   [in FUN_001494cc]
00149536, 00149608, 00149684 socket [in FUN_0014951e, FUN_001495e0, FUN_0014965c]
00124ed2  FUN_00124ed2  -> access + FUN_0011b94e + connect (path-addressed socket)
```

`FUN_00124ed2` accepts a path string, verifies it with `access(path, F_OK)`, checks length `< 0x6c`, creates a socket via `FUN_001256a8(1,1,0)` (domain 1 = `AF_UNIX`, type 1 = `SOCK_STREAM`, protocol 0), copies it into `sockaddr` and calls `connect`. That is a local Unix-domain socket path, not a remote endpoint; the remote domains are used by other routines.

### String-constant fingerprint

`496f2b4b36fd098230244139b444d4ae` appears twice (`.rodata` `0x1436a4` and `0x17ff54`). `com.dts.freefireth` appears at `0x1802ac`. Neither the use nor the derivation of the hex constant was recovered.

## What this proves

- `libanort` performs process/filesystem inspection, directory walking with a bounded loop, companion-library resolution via `dlopen`/`dlsym`/`dladdr`, local Unix-socket connection, and outbound socket calls.
- The OFficial endpoints and package name are embedded in plaintext; detection lists are not.
- `FUN_0011f6dc` and `FUN_0003e484` are the runtime symbol resolvers.

## What this does not prove

- Which exact files are opened/read/checksummed on a live run.
- The concrete detection keywords (instrumentation-framework, root, and code-modification library paths) - they are in the indexed string table and were not decoded.
- That `FUN_0011f6dc` resolves `AnoSDKIoctl` specifically (the strings are present; call pairing is unproven).

## Reproduce

```bash
grep -n "fopen\|strstr\|readlink\|stat\|sendto\|socket\|dlopen\|dlsym" analysis/evidence/libanort/anort_deep.txt
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0011f6dc 00124ed2 001256a8 0003e484
```
