# PC Emulator Translation Model — What the Host Changes

Scope: this document describes how an Android ARM game runs on an x86 Windows emulator (BlueStacks Nxt, ARM translation) at the level needed to reason about static analysis and detection surface. It is a model, not a dump of BlueStacks internals. Nothing here is a technique for defeating ACE.

## 1. Where the binaries come from

The PC build analysed is the Free Fire package installed inside a rooted BlueStacks CN instance:

- package `com.dts.freefireth`
- `versionName 1.135.1`, `versionCode 2019121489`
- ACE build string `XCLOUD_VERSION_ACE_7.7.50.28931`
- ABI shipped: `armeabi-v7a` (32-bit ARM, Thumb-2)
- files: `libanogs.so` 3,973,352 bytes (md5 `9c191a8d3e38e8e49245db0529411378`), `libanort.so` 1,579,092 bytes (md5 `38c25224cae58ea54a7f6f3fee53a7f5`)

The extracted libraries are the guest-side ARM ELF files from the APK, exactly as an Android device would load them.

## 2. The execution model

```
Windows x86_64 host
  └── BlueStacks host process(es)               (x86)
        └── Android guest VM / container         (x86 Android)
              └── app process com.dts.freefireth
                    ├── x86 Android runtime (libc, linker, binder)
                    ├── ARM translation layer  (translates ARM/Thumb blocks on first run)
                    └── ARM guest libraries:
                          libanogs.so  (Thumb-2)
                          libanort.so  (Thumb-2)
                          game libil2cpp.so etc.
```

- The game process is an **Android process**. It runs under the guest Linux kernel (or the emulator's kernel shim) with guest `getpid()`, guest `/proc`, guest filesystem paths (`/data/data/com.dts.freefireth/...`, `/data/app/com.dts.freefireth-1/base.apk`).
- The ARMeabi-v7a libraries are executed through a **binary translation layer** (block translation/caching, register mapping into the x86 emulation engine). The translation is invisible to the guest code itself: `svc` instructions, `ptrace`, `mprotect`, `mmap`, `cacheflush`, and `/proc/self/maps` all behave as ARM Linux semantics through the translator.
- File paths the game reads are guest paths served by the emulator's virtual filesystem (backed by the host's `vms` image / data directories). The APK on disk, inside the guest, is the APK the ACE libraries hash.

## 3. Consequences for the two ACE libraries

### 3.1 Translation, self-integrity, and `cacheflush`

`libanort.so` executes self-modifying/generated code patterns (`mmap(PROT_READ|PROT_WRITE)` → write → `kill` check → `mprotect(PROT_READ|PROT_EXEC)`; `cacheflush` call sites in `FUN_0002ab18`, `FUN_0002bc18`, `FUN_000992d8`, `FUN_000e305c`). On a real ARM CPU, `cacheflush` is required to make new code visible to the instruction fetch unit. Under translation the translator has to honour the same contract — either by translating from the modified memory or by flushing translated blocks when `cacheflush`/`mprotect` is called. Ghidra sees the instructions; whether a given translator handles a given generated code page correctly is an emulator property, not something visible in the ELF.

### 3.2 `/proc` and process identity

`libanort.so` reads procfs (`FUN_0001f7b8`, `FUN_001293cc`, `readlink`/`access`/`stat`/`fstat` call sites). Inside the guest, `/proc/self/maps`, `/proc/<pid>/...`, and `/proc/self/exe` describe the **guest process** and the translated ARM module mappings, not the Windows host. The host process name, host module list, host debugger, and host process handles are outside the guest's procfs view.

That is the boundary that matters for `pc_environment/EXTERNAL_THREAT_MODEL.md`: the guest's ACE libraries inspect guest state; a host-side observer inspects guest memory through the hypervisor, outside the guest.

### 3.3 JNI and the Java layer

`JNI_OnLoad` in `libanogs.so` (Ghidra `0x000fee94`) and `libanort.so` (Ghidra `0x0001fb48`) register native methods against the guest Android JavaVM. `libanogs.so` contains the `com.ace.gamesafe4` package fragment at `0x660d6`; `libanort.so` resolves `libanogs.so`, `AnoSDKIoctl`, and `AnoSDKIoctlOld` through its `dlopen`/`dlsym` helpers (`FUN_0011f6dc`, `FUN_0003e484`). Neither registration nor symbol resolution changes because of translation.

### 3.4 Syscall surface

Ghidra's linear instruction listing finds:

| Library | SVC instructions | Notes |
|---|---:|---|
| `libanogs.so` | 2 | `0x00071ef6 svc 0xd3`, `0x00074c7a svc 0xda`, both outside recovered functions; 9 libc `syscall()` call sites |
| `libanort.so` | 109 | 107 inside 106 functions; dense generated bank `FUN_0010a186`–`FUN_0010f686` |

The raw `svc` instructions are executed by the guest kernel via the translator's syscall path. The PC build's asymmetry — `libanort` carries the SVC bank, `libanogs` does not — is a property of the two local binaries, not of the emulator.

## 4. What is genuinely PC-specific in this build

1. **`libanogs.so` code identical to the older local build.** `.text` is byte-identical to the stale local copy (`md5 9647b8b5206abf22f5f797b3fc26df3f`), differing only in 259 bytes of `.data`. This is the build's own delta, not something the emulator adds.
2. **`libanort.so` is a newer build.** 35 exports versus 6; adds the `xx*` trampolines and `ELF_HOOK_BRIDGE_stub*` slots.
3. **Guest-to-host boundary.** On a phone the guest is the hardware; on the PC emulator there is a hypervisor boundary between the guest process and the Windows host. ACE's static surface is built to inspect the guest. The host is a different machine from the guest's point of view. This is the whole basis of the external threat model chapter.

## 5. What this model does not claim

- It does not claim BlueStacks' translator hides process memory, module lists, or file integrity from the guest ACE code. Everything the guest asks the kernel for is answered by the guest kernel/translator; the static detectors in `libanogs.so` and `libanort.so` work against guest state.
- It does not claim host-side anti-cheat telemetry (BlueStacks itself, or Windows-side monitoring) is absent. Nothing in this static pass examined the host or the emulator's own services. Only the two ACE libraries were analysed.
- It does not reverse-engineer the translator. The translation description is a standard block-translation model used to explain what the guest does and does not see.
