# ff-ace-pc-analysis

> **This is a detection-architecture analysis. It does not ship a bypass, a hook, a patch, or any evasion technique. The goal is to understand what the anti-cheat does, not to defeat it.**

Static-analysis post-mortem of Tencent ACE (`libanogs.so` + `libanort.so`) as shipped in the PC-emulator (x86 Windows BlueStacks, ARM translation) Free Fire build — package `com.dts.freefireth`, `versionName 1.135.1`, `versionCode 2019121489`, ACE build string `XCLOUD_VERSION_ACE_7.7.50.28931` — mirrored against [Lixense's mobile-side analysis](https://github.com/Lixense/ff-ace-anticheat-analysis) (OB54, `versionCode 2019120776`).

No `.so` files, APKs, Ghidra projects, keys, account identifiers, or private-server URLs are committed.

---

## The Wall

The story I kept hearing was that ACE is a wall: a kernel-level product that sees everything, cannot be read from the outside, and turns every question about a Free Fire client into folklore. The public writeups I found before this one mostly repeated that story from the phone side, and the PC-emulator side was treated as the same product in a different wrapper. I did not believe the wrapper was harmless, and I did not want another summary that could not point at a byte.

## What I Found Instead

I extracted the two ACE libraries from the installed `com.dts.freefireth` package inside a rooted BlueStacks CN instance and read them statically. What I found was stranger and more concrete than the wall story: `libanogs.so` is a scan-and-report library with the APK/certificate checksum machinery and a boot gate, and `libanort.so` is the rebuilt guard library with a generated raw SVC bank, a 64-region checksum initialiser, and a literal `kill(getpid(), 9)` self-termination path. The PC build did not replace ACE with a sealed black box. It carried the ARM guest libraries through an x86 Windows host and left their in-guest checks intact.

## The Byte That Proves It

At Ghidra `0x000ec146`, inside `FUN_000ebc9c` — the core-init routine reached from `AnoSDKInit` through `FUN_000ed960` — a `blx` targets the libc `kill` PLT entry. That is a single call site I can name, read, and check against the bytes. Beside it, `libanort.so` has two functions that map a read/write page, call `getpid()`, call `kill(pid, 9)`, and then mark the page read/execute. Those are not rumors about a wall; they are call instructions with addresses.

## What This Means

The wall story gets the threat model backwards. The four detection causes Lixense proved on mobile are in-guest, in-process checks: the APK on disk, the certificate, mapped code pages, and the two ACE libraries' own text. On a PC emulator those checks still run inside the ARM guest, and they still see stock guest state. What changes is that a separate Windows process can sit outside the guest at the hypervisor boundary. That does not make an external observer invisible in general, and this repo does not ship one; it means the client detectors are not a magic wall around the host boundary. The rest of this README shows the bytes behind that conclusion.

---

## 1. Why This Repo Was Made

Most of the existing writeups I could find were written from the phone side and described ACE as a single kernel-adjacent blob. They rarely separated the scan/report library from the guard/runtime library, they often repeated Lixense's numbers without checking whether a newer build still matched them, and almost none of them treated the PC-emulator build as its own binary with its own `.data` and export deltas. I wanted a teardown where every claim ended at a function address, a decompile excerpt, a hash, or a command I could rerun.

The build I chose is the Free Fire PC-emulator package installed inside a rooted BlueStacks CN instance: `com.dts.freefireth` `1.135.1`, `versionCode 2019121489`, ACE `XCLOUD_VERSION_ACE_7.7.50.28931`. I expected the PC build to be a port of the mobile OB54 libraries, probably with new offsets and maybe a thinner detector set. What I found instead was asymmetric: `libanogs.so` was byte-identical in `.text` to an older local copy and differed by only 259 bytes in `.data`, while `libanort.so` was a materially new build with 35 exports against the older build's 6, a generated raw SVC bank, and new `xx0..xxf` context-save trampolines.

The secondary reason is hygiene: a public, evidence-first teardown of an anti-cheat should be boring to a lawyer and useful to a reverse engineer. I did not run the game against a modified build, and I did not execute the runtime ban-trigger harness; where a claim comes from Lixense it is marked as such. Every static claim I make here names the function, the address, the excerpt, the hash, or the repro command. The six paths below are the Free Fire PC shapes I kept hitting before I opened a disassembler — they are why the analysis took the shape it did.

---

## HOW TO READ THIS REPO

**If you do not reverse engineer:**

- Start with the [Glossary](#glossary) at the end and read `§3 Short Version` for the shape of the two libraries.
- Then read one worked example — the `AnoSDKInit` walkthrough in `§7.1` or the address explanation in `§6.2` — to see how an address becomes a claim.
- You do not need the notes or the evidence TSVs to follow the main argument; they are there when a claim needs checking.

**If you do reverse engineer:**

- Read `§7 What I Proved` for the findings and then open the note named on each finding for the fuller call-line and decompile evidence.
- Keep the address convention from `§6.2` beside you: Ghidra address = ELF virtual address + `0x10000`.
- Use `§6` to rerun the numbers and `analysis/evidence/` to compare the raw output with the prose.

---

## 2. What This Repo Is

A **detection-architecture post-mortem**: what the two ACE libraries expose, how they initialise, how they hide strings, what they look for, how they terminate the process, and how they protect themselves. I wrote it from static analysis only (Ghidra 12.2 headless, Python 3.11, capstone, raw ELF parsing).

What it is **not**:

- not a cheat, trainer, automation script, or mod menu;
- not instructions for altering, defeating, or hiding from the anti-cheat;
- not a redistribution of Tencent/Garena binaries or Garena signing material;
- not a reproduction of Lixense's runtime experiments (I did not run the ban-trigger harness; where a claim comes from Lixense it is marked as such).

The unit of evidence is the **function**. The repo ships decompiled excerpts, call-line tables, symbol dumps, SVC listings, and the headless Ghidra scripts that produced them. Anyone with the same two `.so` files can rerun every number.

---

## 3. Short Version

On the PC-emulator Free Fire build, ACE is still the same two-library design as the mobile product, but the build has moved inside the guard half: `libanogs.so` carries the `AnoSDK*` scan-and-report surface, the APK/certificate metadata, and the boot gate, and its code is frozen relative to the older local copy; `libanort.so` is the rebuilt guard library with 35 exports, a generated 109-instruction SVC bank, a 64-region checksum initialiser, and literal `kill(getpid(), 9)` wrappers. Both libraries run as `armeabi-v7a` guest ARM ELFs inside the x86 BlueStacks host, so their file, certificate, code-page, and self-integrity checks still inspect guest state.

- **The PC build is newer than Lixense's but the outward-facing library barely moved.** `libanogs.so` (3,973,352 bytes, md5 `9c191a8d3e38e8e49245db0529411378`) is byte-identical in `.text` to the older local copy the Ghidra project was first built from; only 259 bytes in `.data` differ. Exports: 21, same shape as Lixense's 21.
- **The guard library was rebuilt.** `libanort.so` (1,579,092 bytes, md5 `38c25224cae58ea54a7f6f3fee53a7f5`) exports 35 symbols where the old build exported 6. The new ones are `___cxa`, 12 `ELF_HOOK_BRIDGE_stub*` slots (all zero bytes), 16 `xx0..xxf` save-context trampolines, plus the existing `JNI_OnLoad`, `unwind_xx_info_query`, `unwind_xx_ioctl`, `tp_syscall_imp`, `g_acf_array`, `g_aco_array`.
- **The four proven ban causes from Lixense are statically present in this build**:
  1. module-segment mapping + three checksum routines dispatched from `FUN_0024267c` → `FUN_00241b44` in `libanogs.so`;
  2. certificate/signature intake via `AnoSDKOnRecvSignature` → `FUN_000f0d0c` with the `CertMD5` field and `TSS_SDK_SIGDATA` marker;
  3. code-integrity scanning of mapped segments plus the reason strings `inline_hook_opcode_dismatch`, `ms_hook_opcode`, `ms_set_inlie_hook`, `set_inline_hook_error`;
  4. self-protection + self-kill: `kill` calls inside the boot chain and in two `mmap(PROT_READ|PROT_WRITE) → getpid() → kill(pid, 9) → mprotect(PROT_READ|PROT_EXEC)` functions in `libanort.so`.
- **The raw syscall surface is split asymmetrically in this build.** Ghidra finds **2** SVC instructions in `libanogs.so` and **109** in `libanort.so` (107 inside 106 functions, nearly all in one generated run from `FUN_0010a186` to `FUN_0010f686`). Lixense reported 114 SVC sites in their build; I did not reproduce that count in `libanogs.so`.
- **The PC emulator does not remove the client detectors.** It relocates the game into an ARM-translated guest process inside the x86 BlueStacks host. Everything the two libraries inspect about the APK, the certificate, and their own text still exists inside that guest. What changes is who else can see across the boundary (`pc_environment/EXTERNAL_THREAT_MODEL.md`).

---

## 4. What ACE Actually Is

ACE (Anti-Cheat Expert) is Tencent's client/server anti-cheat stack. Inside the game APK it is two native libraries plus glue:

| Component | Role | Present in this build |
|---|---|---|
| `libanogs.so` | Scan/orchestration layer. Exports the `AnoSDK*` API; JNI bridge; report construction; module-mapping + checksums; debugger/root/emulator telemetry; MS/MRPCS dispatch. | 3,973,352 bytes, md5 `9c191a8d3e38e8e49245db0529411378` |
| `libanort.so` | Guard/runtime layer. JNI registration of its own; indexed string accessor; generated raw SVC bank; guard checksum helpers; independent socket/sendto path; self-termination. | 1,579,092 bytes, md5 `38c25224cae58ea54a7f6f3fee53a7f5` |
| Java side (`com.ace.gamesafe4` fragment) | Loads the libraries and forwards lifecycle/signature callbacks. | Plaintext package fragment in `libanogs.so` `.rodata` at `0x660d6` |
| Server side | Evaluates reports and applies verdicts. Not observable statically. | Out of scope |

The reporting channel is **the game's own callback**, not an ACE-owned socket. `libanogs.so` logs the callback name `init_info->tss_sdk_send_data_to_svr:%p` at `0x60a90` and carries report channels `tdm_report`, `COREREPORT`, `ReportComplaint`, `tdm_dev_info`, `MRPCS_ANDROID`. `libanort.so` also contains standalone network primitives (`socket`, `connect`, `sendto`) and two embedded Free Fire endpoints (`dl.castle.freefiremobile.com`, `csoversea.stronghold.freefiremobile.com`). The client formats and ships; the server decides.

The "kernel-level" description people use is imprecise. In this build:

- the syscall layer is userland code in `libanort.so` (raw `svc` instructions in a generated bank that skip the libc PLT for those calls);
- the integrity layer maps and checksums module segments from `libanogs.so` and binds its own code to self-termination in `libanort.so`;
- the process still runs as an ordinary Android app process, and on the PC emulator that process is the ARM-translated guest.

---

## Six Free Fire PC Scenarios

These are the six Free Fire PC shapes I kept running into before I had a disassembler open. They are written as hypotheticals about the PC-emulator build; the addresses come after the explanation so the plain-English shape is readable first. None of them is a recipe, and none of them ends with a control that beats ACE.

### Scenario 1 — The patched APK inside the emulator

Suppose a Free Fire installation for `com.dts.freefireth` inside a BlueStacks guest has a modified APK and a replacement certificate. The guest filesystem stays the guest's filesystem: an x86 host can see the emulator's disk image, but the running ARM guest still sees its own `/data/app/com.dts.freefireth-1/base.apk` and its own signature when it asks the guest kernel.

That matters because `libanogs.so` reads the package on disk and checks its certificate through the same in-guest shape as the mobile build. After the explanation, the addresses are: the APK/module checksum dispatcher `FUN_0024267c` at Ghidra `0x0024267c` (RVA `0x23267c`) is a 21-way switch that sends case 3 to the checksum handler `FUN_00241b44` at Ghidra `0x00241b44` (RVA `0x231b44`); the certificate field `CertMD5` is a plaintext string at VA `0x5f4da`; and the signature-intake export `AnoSDKOnRecvSignature` at Ghidra `0x000fc996` (RVA `0xec996`) forwards to `FUN_000f0d0c` at Ghidra `0x000f0d0c` (RVA `0xe0d0c`). On the guard side, Lixense's mobile analysis identifies a native v2 signing-block parser in `libanort.so` (`sub_851D8` in their RVA numbering); I did not map an equivalent routine in this PC build, but this build's `libanort.so` still contains `fopen`/`fread`/`fstat` file-reading wrappers. This is the PC-emulator parallel to Lixense's mobile proven cause #1: the detector lives inside the guest and the modified APK stays visible to it.

Takeaway: a modified APK or certificate inside the BlueStacks guest is still an in-guest `libanogs.so` and `libanort.so` problem, because the guest filesystem is the only filesystem the guest ACE code can read.

### Scenario 2 — The injected DLL inside the emulator process

Suppose a Windows DLL is loaded into the BlueStacks host process `HD-Player.exe`, or into the guest worker that hosts the emulator on the Windows side. The guest process still runs stock Free Fire for `com.dts.freefireth`; what changed is on the host side of the host/guest boundary.

From inside the guest, `libanogs.so` and `libanort.so` inspect guest mappings, guest `/proc`, and guest code pages. The x86 host PE image is not an ARM guest ELF mapping and sits outside their model. After the explanation, the addresses that would see guest-side changes are the APK/module checksum dispatcher `FUN_0024267c` at `0x0024267c` / `FUN_00241b44` at `0x00241b44` in `libanogs.so`, and the self-kill wrappers `FUN_0011a7c4` at `0x0011a7c4` and `FUN_0011a870` at `0x0011a870` in `libanort.so`; if the guest's own APK, code, and `libanort.so` `.text` are unchanged, those checks see stock bytes. The open question I could not settle from the two libraries is whether BlueStacks itself logs or refuses a host-side hooked read path; that belongs to the emulator's own integrity surface, which I did not analyse.

Takeaway: the host/guest boundary separates an x86 host DLL from the ARM guest ELF checks in `libanogs.so` and `libanort.so`, but the emulator's own host-side logging remains an open question.

### Scenario 3 — The external reader via the hypervisor

Suppose a separate Windows process reads Free Fire guest memory from outside the guest, through the hypervisor boundary, using a primitive such as `PGMPhysSimpleReadGCPhys` or a BlueStacks equivalent. The `com.dts.freefireth` process inside the emulator is untouched: no guest page is written, no guest file changes, and no `libanort.so` code is altered.

The four proven causes from Lixense all read guest state, so an unmodified guest gives them no difference to report. After the explanation, those four surfaces are the `libanogs.so` APK/module checksum dispatcher `FUN_0024267c` at `0x0024267c` and `FUN_00241b44` at `0x00241b44`; the signature-intake path `AnoSDKOnRecvSignature` at `0x000fc996` and `FUN_000f0d0c` at `0x000f0d0c`; the mapped-code checks behind the inline-hook reason strings consumed by `FUN_0025bc4c` at `0x0025bc4c`; and the `libanort.so` guard layer, including the 64-region initialiser `FUN_000e237c` at `0x000e237c` and the `kill(getpid(), 9)` wrappers `FUN_0011a7c4` at `0x0011a7c4` and `FUN_0011a870` at `0x0011a870`. The behavioural and server-side surface remains: a client whose movement speed exceeds 45 m/s, whose position snaps as a teleport, or whose health collapses at an impossible frame rate can still be judged from game-state data even when the in-guest bytes are pristine. This scenario is PC-specific because the hypervisor boundary is what lets a host process read guest memory without touching guest code; on a phone there is no equivalent host-side hypervisor viewer.

Takeaway: a host-side hypervisor reader leaves the four in-guest `libanogs.so` and `libanort.so` causes with nothing to report, but behavioural and server-side checks on Free Fire game state remain outside that conclusion.

### Scenario 4 — The frame-capture and input-injection app on the host

Suppose a Windows application captures Free Fire frames from the BlueStacks window through Windows Graphics Capture or a shared texture, and sends input to the emulator with `SendInput`. The `com.dts.freefireth` guest stays stock, and the app never reads guest memory.

Pixels are not memory. A host app working from captured frames and injected input can draw overlays over the host window, but it has no true memory ESP and no true memory aim inside the guest. After the explanation, the in-guest surfaces that see no code or file change are the `libanogs.so` checksum dispatch at `FUN_0024267c` at `0x0024267c` and `FUN_00241b44` at `0x00241b44`, the signature path at `AnoSDKOnRecvSignature` at `0x000fc996` and `FUN_000f0d0c` at `0x000f0d0c`, and the `libanort.so` guard wrappers `FUN_0011a7c4` at `0x0011a7c4` and `FUN_0011a870` at `0x0011a870`; `libanort.so`'s procfs parser `FUN_0001f7b8` at `0x0001f7b8` and directory walker `FUN_001293cc` at `0x001293cc` inspect guest state, not Windows host windows. This scenario is PC-specific because frame capture and input injection are host Windows facilities aimed at an emulator window, not an in-guest Android service.

Takeaway: host-side frame capture plus `SendInput` changes no Free Fire guest bytes, so the in-guest `libanogs.so` and `libanort.so` checks stay quiet, but the method is pixel-and-input only and gives no memory ESP or memory aim.

### Scenario 5 — The kill-the-anticheat shortcut inside the emulator guest

Suppose someone inside the BlueStacks guest tries to stop Free Fire's ACE libraries directly, either by neutralising the `AnoSDKInit` boot gate in `libanogs.so` or by changing bytes in `libanort.so`'s `.text`. The guest process is the `com.dts.freefireth` ARM process, and the files it modifies are guest files.

The boot gate is not an empty switch. After the explanation, the call chain is `AnoSDKInit` at Ghidra `0x000f6e04` (RVA `0xe6e04`) calling `FUN_000ed960` at `0x000ed960`, which calls the core-init routine `FUN_000ebc9c` at `0x000ebc9c`; that routine carries the `kill` call at Ghidra `0x000ec146` and calls the state reporter `FUN_0037570c` at `0x0037570c`. Lixense reports that neutralising `AnoSDKInit` freezes game boot through the resource-download handshake; I did not rerun that runtime experiment, but the static chain is present. In `libanort.so`, a changed `.text` faces the 64-region checksum initialiser `FUN_000e237c` at `0x000e237c` and the two self-kill wrappers `FUN_0011a7c4` at `0x0011a7c4` (kill call at `0x0011a82e`) and `FUN_0011a870` at `0x0011a870` (kill call at `0x0011a8da`), each doing `mmap` read/write, `getpid()`, `kill(pid, 9)`, then `mprotect` read/execute. `libanort.so` also has an independent report surface: Lixense names a report sink `sub_60D86` and uploader `sub_B6CDC` on mobile, and this PC build shows the independent socket/sendto primitives `FUN_00124ed2` at `0x00124ed2`, `FUN_001256a8` at `0x001256a8`, `FUN_000979ee` at `0x000979ee`, `FUN_00097d2a` at `0x00097d2a`, `FUN_001256fe` at `0x001256fe`, and `FUN_001494cc` at `0x001494cc`. This is the PC-emulator parallel to Lixense's mobile findings on the same boot gate and self-kill shape.

Takeaway: touching `AnoSDKInit` or `libanort.so` `.text` inside the BlueStacks guest meets the boot chain, the guard checksum path, and independent reporting in the same guest process.

### Scenario 6 — The emulator itself, modified

Suppose the BlueStacks emulator itself is changed: `HD-Player.exe` is modified, the emulator's read path is altered, or the guest image is edited before Free Fire starts. The `com.dts.freefireth` package inside the guest can still be stock, with an intact APK, certificate, and `libanogs.so` and `libanort.so` `.text`.

If the guest-side APK, certificate, mapped code, and `libanort.so` text are unchanged, the ACE detectors have no guest-side difference to report. After the explanation, those detectors are the `libanogs.so` APK/module checksum dispatcher `FUN_0024267c` at `0x0024267c` and `FUN_00241b44` at `0x00241b44`, the signature path `AnoSDKOnRecvSignature` at `0x000fc996` and `FUN_000f0d0c` at `0x000f0d0c`, and the `libanort.so` guard initialiser `FUN_000e237c` at `0x000e237c` with the self-kill wrappers `FUN_0011a7c4` at `0x0011a7c4` and `FUN_0011a870` at `0x0011a870`; `libanort.so`'s procfs reader `FUN_0001f7b8` at `0x0001f7b8` sees the guest view of `/proc`, not the Windows host's emulator files. BlueStacks's own integrity checking is outside the scope of this analysis and I did not examine it. This is the PC-specific counterpart to Lixense's mobile frame: on mobile there is no separate x86 emulator host layer sitting under the guest, whereas here the emulator itself is another software layer. It is also a parallel to Lixense's mobile cause #4 only in the narrow sense that both concern self-protection around the ACE libraries, not the surrounding platform.

Takeaway: an untouched Free Fire guest leaves the in-guest `libanogs.so` and `libanort.so` detectors with nothing to report, while the BlueStacks host layer's own integrity is outside what these two libraries prove.

---

## 5. What This Repo Contains

```
ff-ace-pc-analysis/
├── README.md
├── LICENSE
├── .gitignore
├── analysis/
│   ├── libanogs/
│   │   ├── IDENTITY.txt            md5/sha1/sha256/size + comparison to Lixense and stale copy
│   │   └── notes/
│   │       ├── 01_exports.md       21 defined exports, RVAs, sizes, decompile excerpts
│   │       ├── 02_init_flow.md     AnoSDKInit → FUN_000ed960 → FUN_000ebc9c; state reporter FUN_0037570c
│   │       ├── 03_string_decryption.md  plaintext report vocabulary, indexed lookup helpers, MS/MRPCS dispatcher
│   │       ├── 04_detection_targets.md  APK/cert, signature intake, module CRC dispatch, telemetry fields
│   │       ├── 05_kill_chain.md    kill/ptrace/fork sites, boot-chain kill, reporter functions
│   │       ├── 06_self_protection.md    code-integrity dispatch, flattening, .data build delta
│   │       └── 07_svc_bank.md      Ghidra SVC count (2) vs raw byte scan, libc syscall() sites
│   ├── libanort/
│   │   ├── IDENTITY.txt
│   │   └── notes/
│   │       ├── 01_exports.md       35 exports, bridge slots, xx trampolines, table sizes
│   │       ├── 02_init_flow.md     JNI_OnLoad, native registration, dlopen resolver, endpoints
│   │       ├── 03_string_decryption.md  indexed accessor FUN_0010f6a4, byte-table layer, compression-shaped helper
│   │       ├── 04_detection_targets.md  procfs/filesystem inspection, directory walk, sockets, constants
│   │       ├── 05_kill_chain.md    kill/ptrace/fork/execv/_exit, mmap→kill→mprotect pair
│   │       ├── 06_self_protection.md    xx trampolines, 64-region guard initialiser, SVC bank, guard checksum call sites
│   │       └── 07_svc_bank.md      SVC distribution, independent report path
│   └── evidence/
│       ├── libanogs/               anogs_snap.txt, anogs_exports_decomp.txt, anogs_decomp_new.txt,
│       │                           key_clean.txt, strfuncs_clean.txt, svc_scan2.txt,
│       │                           anogs_dynsym.txt, libanogs_strings.tsv
│       └── libanort/               anort_snap.txt, anort_deep.txt, anort_decomp.txt, anort_key_clean.txt,
│                                   anort_exports_disasm.txt, elf_sections.txt, anort_dynsym.txt,
│                                   libanort_strings.tsv
├── pc_environment/
│   ├── EMULATOR_TRANSLATION.md     ARM guest on x86 Windows host; what the translation does to the analysis surface
│   ├── EXTERNAL_THREAT_MODEL.md    separate-process observation vs the four detection surfaces
│   └── COMPARISON_LIXENSE.md       side-by-side: this PC build vs Lixense OB54
├── tools/
│   ├── AnogsSnap.java              Ghidra headless post-script: exports, SVCs, call lines, string consumers
│   ├── AnortSnap.java              Ghidra headless post-script for libanort
│   ├── AnortDeep.java              call-line dump + SVC-by-function table
│   ├── AnortKey.java               targeted decompile of libanort key functions
│   ├── importlib_clean.py          filter evidence files by function name/address
│   ├── svc_scan2.py                section-restricted raw SVC byte-pattern scan
│   └── anort_exdis.py              ELF export parser + Thumb disassembler for libanort
└── scripts/                        (reserved for one-shot reproduction scripts; empty in this revision)
```

Note counts: **7 notes for `libanogs.so`**, **7 notes for `libanort.so`**, **3 PC-environment documents**, 2 identity files, 16 evidence files, 7 tools.

---

## 6. Reproducing the Numbers

### 6.1 The two binaries

I extracted the libraries from the installed `com.dts.freefireth` (`versionName 1.135.1`, `versionCode 2019121489`) — `base.apk` and `split_config.armeabi_v7a.apk` — and verified:

| File | Size | md5 | sha1 | sha256 |
|---|---:|---|---|---|
| `libanogs.so` | 3,973,352 | `9c191a8d3e38e8e49245db0529411378` | `6153e82ec89607511aa3a15190f20577db8179c3` | `fc22236ad446a5c2397f452ccea3c248822a77a5e8bc66e7f05fbd733e63b1f7` |
| `libanort.so` | 1,579,092 | `38c25224cae58ea54a7f6f3fee53a7f5` | `2798e95a383a254a6d4b823e15a47a2e4319d4da` | `1d8d78ea8e00df29c20eaff23099a9c0d3f7d51f19be896453c07c4a0552f51e` |

Neither matches Lixense (OB54 v1.126.1, `versionCode 2019120776`):

| File | This build | Lixense | Match |
|---|---|---|---|
| `libanogs.so` | `9c191a8d3e38e8e49245db0529411378` | `2810a5336fe644240a8d23885c7c5de4` | no |
| `libanort.so` | `38c25224cae58ea54a7f6f3fee53a7f5` | `45cdcf19a674fc7336bb5c560e13f11a` | no |

Full identity records and older-build comparisons: `analysis/libanogs/IDENTITY.txt`, `analysis/libanort/IDENTITY.txt`.

### 6.2 Address convention — RVA vs Ghidra address in plain English

An ELF file describes its code and data as offsets from where the loader will put the image. The **RVA** (relative virtual address) is that offset — the value `.dynsym` stores for an exported function. A **Ghidra address** is the address Ghidra displays after it has placed the binary at a chosen base. In this repo I imported both libraries at base `0x10000`, so the rule is: **Ghidra address = ELF virtual address + `0x10000`**, and subtracting `0x10000` from a Ghidra address gives the RVA in Lixense's numbering.

A worked example makes the arithmetic visible. `AnoSDKInit` has `.dynsym` value `0xe6e05`; the low bit is the ARM Thumb bit, so the function's real RVA is `0xe6e04`. Add `0x10000` and Ghidra shows the function entry at `0x000f6e04`. Lixense, using IDA-style RVAs, would call the same function `0xE6E04`. If a note quotes `FUN_00241b44` at Ghidra `0x00241b44`, the matching RVA is `0x231b44`, which is the address Lixense lists for the APK/module checksum handler. This is why the notes cite both forms: the RVA is the value in the ELF symbol table, and the Ghidra address is the value in the evidence files the scripts produced. When a string VA from `libanogs_strings.tsv` is quoted it is the ELF virtual address unless explicitly called a file offset.

### 6.3 Headless Ghidra

The evidence files were produced with Ghidra 12.2 and JDK 25:

```powershell
$env:JAVA_HOME = "<jdk-25-home>"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
$gh = "<ghidra>\support\analyzeHeadless.bat"

# 1) Import and analyse a fresh copy of libanort.so
& $gh "$PWD\ghidra\anort_proj" ace_anort -import "$PWD\libanort.so" -loader BinaryLoader -processor "ARM:LE:32:v7" -cspec default

# 2) Run the post-scripts (paths inside the scripts are relative to the project)
& $gh "$PWD\ghidra\anort_proj" ace_anort -process libanort.so -noanalysis `
      -postScript "$PWD\tools\AnortSnap.java" "$PWD\out_anort"
& $gh "$PWD\ghidra\anort_proj" ace_anort -process libanort.so -noanalysis `
      -postScript "$PWD\tools\AnortDeep.java" "$PWD\out_anort"
& $gh "$PWD\ghidra\anort_proj" ace_anort -process libanort.so -noanalysis `
      -postScript "$PWD\tools\AnortKey.java" "$PWD\out_anort"
```

For `libanogs.so`, the saved project `Anogs` contains `libanogs.so` at base `0x10000`; the code is byte-identical to the current build, so only the post-script needs to run:

```powershell
& $gh "<ghidra_projects>\Anogs" libanogs -process libanogs.so -noanalysis `
      -postScript "$PWD\tools\AnogsSnap.java" "$PWD\out_anogs"
```

The reconstructed evidence in `analysis/evidence/` is the output of those scripts. To re-derive them from a clean project, import with the ELF loader (`-import libanogs.so` / `libanort.so` without `-loader BinaryLoader`, which resolves dynamic symbols and relocations automatically), then rerun the post-scripts.

### 6.4 ELF parsing, hashes, SVC scan, exports

```bash
# hashes from a folder containing the extracted libs
md5sum libanogs.so libanort.so
sha1sum libanogs.so libanort.so
sha256sum libanogs.so libanort.so

# section-restricted raw SVC byte scan (libanogs .text off 0xd55e0 size 0x2c3484; libanort .text off 0xf490 size 0x12ac30)
python tools/svc_scan2.py 0xd55e0 0x2c3484 libanogs.so libanort.so
# -> libanogs.so text Thumb SVC halfwords: 135 ARM SVC words: 2
# -> libanort.so  text Thumb SVC halfwords: 111 ARM SVC words: 53

# libanort export disassembly (dynsym parse + Thumb disassembly)
python tools/anort_exdis.py libanort.so anort_exports_disasm.txt

# filter any evidence file down to specific functions
python tools/importlib_clean.py analysis/evidence/libanogs/anogs_exports_decomp.txt 000f6e04 000ebc9c
python tools/importlib_clean.py analysis/evidence/libanort/anort_key_clean.txt 0011a7c4 0011a870
```

`tools/` scripts take input/output paths as arguments; the copies in this repo were normalised to relative paths. Nothing in the repo connects to a game server, an emulator, or a device.

---

## 7. What I Proved

These are the findings. Below each is the byte that proves it.

### 7.1 `libanogs.so` — exports and boot chain

- **21 defined dynamic exports**: 20 `AnoSDK*` entry points plus `JNI_OnLoad`. The full table with RVAs and sizes is in `analysis/libanogs/notes/01_exports.md`.
- **Boot chain**: `AnoSDKInit` (Ghidra `0x000f6e04`, RVA `0xe6e04`) calls `FUN_000ed960(param_1)` (Ghidra `0x000ed960`, RVA `0xdd960`), which calls `FUN_000ebc9c` (Ghidra `0x000ebc9c`, RVA `0xdbc9c`, three arguments). `AnoSDKInit` also calls `FUN_0037570c(state, code)` (Ghidra `0x0037570c`, RVA `0x36570c`), a generic state/event reporter called from many sites with small code values (`0`, `1`, `2`, `3`, `4`, `5`, `6`, `0x10`, `0x58`, `0x1a`, `0xffffffb8`, `0xffffffee`).
- **A `kill` call sits inside the boot chain**: `FUN_000ebc9c` contains `000ec146 blx 0x003a8b30 -> kill` (`analysis/evidence/libanogs/anogs_snap.txt`).
- **Signature intake is an export**: `AnoSDKOnRecvSignature` (Ghidra `0x000fc996`, RVA `0xec996`) forwards four arguments to `FUN_000f0d0c` (Ghidra `0x000f0d0c`, RVA `0xe0d0c`). `FUN_000f0d0c` validates non-null/empty inputs and dispatches to `FUN_000e99b0(0x22, ...)` / `FUN_000e99b0(0xffffffe6, ..., 0x31)`.
- **Report extraction is an export**: `AnoSDKGetReportData` (Ghidra `0x000f8b4a`, RVA `0xe8b4a`) reaches `FUN_0037570c(1,4)` and `FUN_000e6ac0()` in its live flattened branches.

**Worked example — `AnoSDKInit` is the boot gate that starts the scan layer.** `AnoSDKInit` is the exported function the game calls to bring ACE up; its flattened body moves an internal state variable through branches, and one of those branches invokes the setup chain that eventually reaches the scan/report layer. The four decompiled lines below are from `analysis/evidence/libanogs/anogs_exports_decomp.txt`:

```c
if (puStack_3c == (uint *)0xa091a2ca) {
  FUN_000ed960(param_1);
  *puStack_30 = 0x3b40;
  uStack_29 = param_1 < 0x80000000;
```

Line 1 checks whether the flattening state variable `puStack_3c` holds the key for the next real block. Line 2 calls `FUN_000ed960(param_1)`, the setup dispatcher that calls the core-init routine `FUN_000ebc9c` and arms the reporting path. Line 3 writes `0x3b40` through `puStack_30`, a fixed state/flag value used by that block. Line 4 records a boolean derived from `param_1` (whether it is below `0x80000000`) into `uStack_29`, which the later call to `FUN_0037570c` uses as the first event argument. In plain terms: if the obfuscated state machine has arrived at the boot branch, run the setup chain, set a fixed value, and classify the incoming argument for the reporter.

### 7.2 `libanogs.so` — detection surfaces

- **APK/module checksum dispatch**: `FUN_0024267c` (Ghidra `0x0024267c`, RVA `0x23267c`) is a switch on `*(int *)(param_1 + 0x28)` over 21 cases that dispatch to `FUN_00241b44` and siblings. `FUN_00241b44` (Ghidra `0x00241b44`, RVA `0x231b44`) maps a target module segment (`FUN_002564fc` / `FUN_00256374`) and computes one of three checksums over `local_10 + *(int *)(param_1 + 0x38)` with length `*(param_1 + 0x3c)`: `FUN_002143b0`, `FUN_00219a88`, `FUN_0021c998`.
- **Reason vocabulary in plaintext**, consumed by one central dispatcher `FUN_0025bc4c` (Ghidra `0x0025bc4c`): `inline_hook_opcode_dismatch`, `ms_hook_opcode`, `ms_set_inlie_hook`, `set_inline_hook_error`, `mrpcs_data_crc_error`, `mrpcs_common_data_not_match!`, `mrpcs_single_data_not_match!`, `mrpcs_data_len_error`, `mrpcs_data_mode_name_len_error`, `ms_rule_exe_fail`, `ms_rule_op_is_change`, plus scan/protocol strings `ms_scan_start`, `ms_fc_start`, `ms_push_game`, `ms_game_remain`, `ms_game_data_toolong`, `wild scan`. Call-site addresses are in `analysis/evidence/libanogs/strfuncs_clean.txt`.
- **Certificate/APK fields**: `CertMD5` (`0x5f4da`), `apk_path` (`0x5f61c`), `apk_path:%s` (`0x5f1ef`), `apk_path=%s` (`0x5fd8d`), `TSS_SDK_SIGDATA` (`.data` VA `0x39f100`), package `com.dts.freefireth` (`0x65f6e`), `/data/data/%s/files` (`0x5f278`), `/sdcard/Android/data` (`0x607ce`).
- **Debugger / root / emulator telemetry**: `debugger=%s` (`0x5fd99`), `debugger:%s` (`0x60c8c`), `|emulator_name=` (`0x6507d`), `mt2_no_root` (`0x60f77`), `name=%s|rate=%.2f|is_root=%d` (`0x66283`), `key=%s|allow=%d` (`0x60a55`).
- **Report channels**: `tdm_report` (`0x5fb4e`), `COREREPORT` (`0x62d05`), `ReportComplaint` (`0x6043b`), `tdm_dev_info` (`0x64f43`), `init_info->tss_sdk_send_data_to_svr:%p` (`0x60a90`), `MRPCS_ANDROID` (`0x6530d`), `mrpcs_lib` (`0x65acc`).
- **APK/cert string coverage**: `apk_path`, `CertMD5`, `TSS_SDK_SIGDATA`, `emulator_name`, `is_root`, `debugger`, `tdm_report`, `COREREPORT`.

**Worked example — the APK-checksum dispatcher chooses a handler and then measures a mapped segment.** `FUN_0024267c` is the dispatcher that reads a type field from the caller's structure and selects one of 21 handlers; `FUN_00241b44` is the checksum handler reached for case 3. Four decompiled lines from `analysis/evidence/libanogs/key_clean.txt` show the selection:

```c
switch(*(undefined4 *)(param_1 + 0x28)) {
case 3:
  FUN_00241b44(param_1,param_2,param_3,0,0);
  break;
```

Line 1 reads the 4-byte selector at offset `0x28` from the structure pointed to by `param_1` and branches on its value. Line 2 labels the branch taken when the selector equals 3. Line 3 calls `FUN_00241b44` with the same structure, two output/context pointers, and two zero flags; inside that handler, `FUN_002564fc`/`FUN_00256374` map the target module segment and one of `FUN_002143b0`, `FUN_00219a88`, or `FUN_0021c998` hashes a range at `local_10 + offset` with the length from the structure. Line 4 closes the switch case. In plain terms: read a job type, pick the matching routine, and for type 3 map the requested segment and run a checksum over it.

### 7.3 `libanogs.so` — termination and self-protection

- **Process-control imports and call instructions** (`anogs_snap.txt`): `kill` 5, `ptrace` 19, `fork` 2, `_exit` 2, `exit` 2, `abort` 359, `syscall` 9, `prctl` 12, `getpid` 28, `gettid` 8, `mprotect` 21, `mmap` 10, `dlopen` 35, `dlsym` 52, `dladdr` 12, `pthread_create` 7, `fopen` 20, `fread` 9, `opendir` 5, `readdir` 5, `readlink` 3, `socket` 4, `connect` 1, `popen` 2, `openlog` 2.
- **Three real `kill` call sites**: `FUN_000ebc9c` (Ghidra `0x000ec146`), `FUN_0016be28` (Ghidra `0x0016be4c`, `0x0016be70`), plus a thunk `FUN_0036d354` (`0x003a8956 bx r12`) resolved to `kill`, and the PLT entry `kill@0x003a8b30`.
- **Flattening everywhere**: every inspected non-trivial export and string consumer is a control-flow-flattened state machine with 32-bit state keys and opaque arithmetic predicates (`AnoSDKInit`, `AnoSDKGetReportData`, `FUN_000ebc9c`, `FUN_000f0d0c`, `FUN_00241b44`, `FUN_0024267c`, `FUN_0025bc4c`).
- **PC build `.data` delta vs the stale local copy** (md5 `9647b8b5206abf22f5f797b3fc26df3f`): exactly 259 bytes differ, all in `.data` — `0x39ee28-0x39ee2b` (4 bytes), `0x39f150-0x39f1df` (144 bytes), `0x39f1e1-0x39f24f` (111 bytes). Marker `#T#E#R#S#I#G#START#` at `0x39ee08`; token at `0x39ee28` is `0x6aa04d81` → `0x6b09142f`. `.text` is byte-identical.
- **SVC count**: Ghidra's linear instruction listing finds **2** SVC instructions in `libanogs.so` (`0x00071ef6 svc 0xd3`, `0x00074c7a svc 0xda`, both outside recognised functions). Raw byte-pattern scan finds 135 candidate Thumb halfwords and 2 ARM words; those are not a syscall count. The libc `syscall()` import is called 9 times in 5 functions.

### 7.4 `libanort.so` — new build, giant guard surface

- **35 defined dynamic exports** (old build: 6). New: `___cxa`; 12 `ELF_HOOK_BRIDGE_stub0..11` (96 bytes each, all zero bytes in the file); 16 `xx0..xxf` (66 bytes each, save-all-registers trampolines: prologue saves `r0-r12`, `lr`, APSR, `d0-d31`; helper calls; restore; wide branch).
- **`g_acf_array`** (`0x187bd4`, `.data`, 216 bytes = 54 words, values in `.text`/`.rodata` ranges) and **`g_aco_array`** (`0x1892d0`, `.bss`, 84 bytes = 21 words, zero-initialised).
- **`JNI_OnLoad`** at ELF `0xfb49` (Ghidra `0x0001fb48`, size 1128) calls a class-lookup vtable slot at offset `0x18` with `0x10004`, invokes a 7-entry `RegisterNatives`-shaped call (`vtable + 0x35c`), and returns `0x10004` or `-1`.
- **Indexed string layer**: `FUN_0010f6a4(id)` returns strings used everywhere (e.g. IDs `0x2e9f`, `0x2e90`, `0x2ec1`, `0x2eaf`, `0x2edb`, `0x2c15` in `FUN_0001f7b8` and `FUN_00138ca4`); `FUN_0010a186(index)` reads bytes from two runtime-resolved tables (`FUN_00128970`, `FUN_0012897c`).
- **Process/filesystem inspection**: `FUN_0001f7b8` reads a `/proc`-style path and parses an integer with `sscanf`; `FUN_001293cc` walks a directory (`opendir`, `readdir`, bound 10,000), checks paths with `access`/`stat`, and has a `fork`→`execv`→`_exit` child path (`0x0012960a`, `0x0012963e`, `0x00129644`); `FUN_000c2750` and `FUN_0006e6dc` call `fopen`/`fread`; `FUN_000742c4`, `FUN_00074a3e`, `FUN_000773c6` call `fstat`.
- **Guard checksum shape**: `FUN_000e237c` fills 64 regions (`uVar4 != 0x40`) of `0x400`/`0x1000` bytes with a rolling word `iStack_1c = iStack_1c * (int)&iStack_1c + iVar3` and then dispatches through a stack-loaded function pointer.
- **Self-kill pair**: `FUN_0011a7c4` and `FUN_0011a870` each do `mmap(NULL, 0x1000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)` → `getpid()` → `kill(pid, 9)` → `mprotect(addr, 0x1000, PROT_READ|PROT_EXEC)`. `FUN_000a8fb4` is a separate two-call `kill` wrapper.
- **`ptrace` wrapper**: `FUN_0012e2a2` calls `ptrace(...)` (`0x0012e2d2`). `FUN_00138ca4` calls `prctl(4, 1, 0, 0, 0)` (`PR_SET_DUMPABLE`). `FUN_001172d0` spawns a worker with `pthread_create` (`0x0011731e`).
- **String/endpoint plaintext**: `dl.castle.freefiremobile.com` (`0x1436e4`), `csoversea.stronghold.freefiremobile.com` (`0x143764`), `libanogs.so` (`0x143864`), `AnoSDKIoctl` (`0x1438a4`), `AnoSDKIoctlOld` (`0x1438e4`), `496f2b4b36fd098230244139b444d4ae` (`0x1436a4`, `0x17ff54`), `com.dts.freefireth` (`0x1802ac`), `TSS_SDK_SIGDATA` (`0x180b00`).
- **Raw SVC bank**: Ghidra records **109** `svc 0x0` instructions, **107** inside 106 functions. The dense block `FUN_0010a186`…`FUN_0010f686` is a generated bank; additional SVCs sit in `FUN_0001f7b8`, `FUN_00032f38` (2), `FUN_00033184`, `FUN_000e237c`, `FUN_0012640c`, `FUN_00126534`.
- **Independent transport surface**: `FUN_00124ed2` connects a local Unix-domain socket (path length check `< 0x6c`, `access` check); `sendto` appears in `FUN_000979ee`, `FUN_00097d2a`, `FUN_001256fe`, `FUN_001494cc`; `socket` in `FUN_001256a8`, `FUN_0014951e`, `FUN_001495e0`, `FUN_0014965c`.

**Worked example — `FUN_000e237c` initialises the guard's 64 regions.** `FUN_000e237c` is the guard initialiser that fills 64 regions with a rolling word and then dispatches through a stack-loaded function pointer; it is one of the pieces that makes `libanort.so` the guard half rather than just another reporter. Four decompiled lines from `analysis/evidence/libanort/anort_key_clean.txt`:

```c
iStack_1c = iStack_1c * (int)&iStack_1c + iVar3;
*(int *)(iVar3 + uVar7) = iStack_1c;
uVar7 = uVar7 + 4;
} while (uVar7 < uVar5);
```

Line 1 updates the rolling word `iStack_1c` by multiplying it by the current stack address and adding the region base `iVar3`. Line 2 stores that word at the current offset inside the region. Line 3 advances the offset `uVar7` by four bytes. Line 4 loops until the block length `uVar5` (`0x400` or `0x1000` bytes depending on region index) is filled. In plain terms: generate deterministic-looking 32-bit words across each region, then return or dispatch into generated code.

### 7.5 Overall

- The two libraries guard **each other and themselves**: `libanogs` has the APK/module checksum dispatch and reporting; `libanort` has the guard region initialiser, raw SVC bank, its own JNI registration and network primitives, and self-kill.
- The PC build's `libanogs.so` is the same code as the previous build; the PC build's `libanort.so` is a materially new build (export count changed from 6 to 35).
- The mechanisms behind all four of Lixense's proven ban causes are statically present in this PC build. I did not execute the runtime ban-trigger experiments, so "ban cause" causation remains attributed to Lixense; the presence of the detector code is what this repo proves.

---

## 8. The PC Delta

The two numbers that matter in this table are the build generation and the guard/library split: this PC build is newer than Lixense's OB54 (`1.135.1` / `2019121489` versus `1.126.1` / `2019120776`), and the outward scan/report library is effectively the same code family while the guard library was rebuilt with a much larger export surface. That split matters because a reader comparing against Lixense will find the APK/checksum and signature mechanisms at matching RVAs in `libanogs.so` but will not find the same function layout in `libanort.so`; the guard side is where this build moved. Full tables are in `pc_environment/COMPARISON_LIXENSE.md`.

| Area | Lixense (OB54 v1.126.1) | This PC build (v1.135.1) |
|---|---|---|
| `libanogs.so` | md5 `2810a5336fe644240a8d23885c7c5de4`, 3,973,352 bytes | md5 `9c191a8d3e38e8e49245db0529411378`, 3,973,352 bytes — different build |
| `libanort.so` | md5 `45cdcf19a674fc7336bb5c560e13f11a`, 1,406,804 bytes | md5 `38c25224cae58ea54a7f6f3fee53a7f5`, 1,579,092 bytes — different build |
| `libanogs` exports | 21 | 21 |
| `libanort` exports | 6 (per old local build) | 35 |
| `libanogs` SVC sites | 114 SVC sites cited across the analysis (libanog + libanort combined presentation); libanogs-side dynamic SVC bank described | Ghidra: **2** in `libanogs.so`; **109** in `libanort.so`; raw scan counts `135`/`111` candidates (not syscall counts) |
| `libanogs` init_array | 67 Thumb ctors | `.init_array` 0x10c bytes = 67 entries (size match; constructors not individually decompiled) |
| `libanort` checksum VM | `sub_E24BC`, 561 call sites, self-kill `sub_ED584` (`kill(getpid(), 9)`) | Not recovered at an equivalent RVA. Static shape: `FUN_000e237c` 64-region initialiser + two `kill(getpid(), 9)` wrappers (`FUN_0011a7c4`, `FUN_0011a870`) + 109-SVC bank |
| `libanort` symbol table | 6 exports | 35 exports: adds `___cxa`, 12 `ELF_HOOK_BRIDGE_stub*` zero slots, 16 `xx*` trampolines |
| Decoder variants | 92-variant decoder / hex unpacker `sub_36D730` | Not reconstructed. `libanogs`: indexed helpers (`FUN_0038bdd0`, `FUN_0038cbf0`, `FUN_0038d0b8`, `FUN_0038d4b4`, `FUN_0038ccbc`, `FUN_0038f098`, `FUN_0038f7c4`, `FUN_0014417c`) + plaintext vocabulary; `libanort`: indexed accessor `FUN_0010f6a4` + byte-table layer `FUN_0010a186` |
| APK/cert checksum | `libanogs sub_231B44` via dispatcher `sub_23267C`; `libanort sub_5B87C` | `libanogs FUN_00241b44` via `FUN_0024267c` (same RVAs, matching Ghidra +0x10000) — same code. `libanort` file-integrity routine at Lixense's `0x5B87C` not confirmed in this build's notes (see gaps) |
| Re-signed cert parser | `libanort sub_851D8` decodes `APK Sig Block 42` | Plaintext `APK Sig Block 42` / `sub_851D8` equivalent not individually recovered in this pass; signature-intake export `AnoSDKOnRecvSignature` → `FUN_000f0d0c` present. Marked as gap |
| Kernel-adjacent framing | Raw SVC bank in `libanort`; "114 raw ARM SVC syscall sites" | PC `/proc` filesystem is the translated guest's procfs; `/proc/self/maps`-style inspection still sees the ARM guest process. SVC bank lives in `libanort` (109 Ghidra SVCs); `libanogs` has 2 SVCs and routes syscalls through libc `syscall()` |

Three PC-specific observations came out of this analysis:

1. **`libanogs.so` code is frozen across the local build delta.** 259 bytes changed, all `.data`. The Ghidra project from the older copy applies to this build's `.text` without re-analysis. This is a property of the two local builds compared (stale local versus current PC build), not a claim about Lixense's OB54 build.
2. **`libanort.so` is where the build moved.** +172,288 bytes, 29 new exports, the `xx*` trampoline/bridge scaffolding, and the indexed string/byte-table layer. Any PC-targeted work has to account for the new guard library, not the old one.
3. **The PC emulator packaging passes the same guest ACE libraries through.** The emulator's ARM translation loads the same `armeabi-v7a` ACE build; what changes is the host boundary outside the guest. `pc_environment/EMULATOR_TRANSLATION.md` describes the translation model and what it means for the analysis; `pc_environment/EXTERNAL_THREAT_MODEL.md` describes the separate-process model against the four proven causes.

---

## 9. Why the External Architecture Clears the Four Proven Causes

This section is analysis, not instructions. It is the architectural conclusion Lixense reaches for non-root mobile (separate-process tooling) applied to the PC emulator, and it is the reason the PC side is a different threat model.

Lixense's four proven client detection causes are:

1. **modified `base.apk` file hash** (on-disk APK read by `libanogs` and `libanort`);
2. **re-signed certificate** (native v2 signing-block parse plus the `CertMD5` field);
3. **inline `.text` modification** (live mapped code compared against on-disk bytes or ELF section hashes; the detector strings and scanner routines are named in `§7.2`);
4. **`libanort` self-protection** (checksum VM + self-kill on text change).

Every one of the four is an **in-guest, in-process** check: it compares bytes the game process can reach — its own APK file, its own certificate, its own mapped code pages, its own libraries — against expected values and reports the difference. None of them reads a state that lives only outside the game process.

An architecture that keeps Free Fire **completely stock** inside its guest and does its work in a **separate process on the host** (reading guest memory from the hypervisor side on PC, or screen capture plus input injection on Android) never changes any of the four inputs:

- the APK on disk is untouched → the on-disk hashes match the store build;
- the certificate is untouched → the native signing-block parse sees Garena's cert;
- no in-process code page is modified → the live-vs-disk comparison and ELF section checksum see pristine text;
- neither ACE library's own code is modified → no self-protection trigger.

That is what "clears the four proven causes" means: the four detectors have no observable difference to report, because the observed process is stock. It does **not** mean the external process is undetectable in general or that this repo endorses building one. On the PC emulator the hypervisor boundary is the relevant one: the guest cannot see host-side readers unless the hypervisor exposes them, so the host-side tool is outside the guest's evidence model. This is exactly why the external architecture is a separate threat-model chapter and not a fourth ban cause.

The caveat Lixense already names still applies: external observation on Android only sees pixels, and gesture injection is not memory aim. On the PC emulator, the host can see guest memory through the hypervisor, which is the only reason the architecture is discussed here at all. This repo does not ship such a tool and does not describe how to build one. `pc_environment/EXTERNAL_THREAT_MODEL.md` lists which surface each proven cause watches and why a stock-guest, host-side observer produces no input to any of them.

---

## 10. What I Could Not Confirm

These are my honest gaps. Each one is a place where a static answer would be guessing.

1. **Runtime behaviour of any detector.** I did not instrument a device or emulator run beyond extracting the binaries. Every "the detector can do X" claim is static code structure. Ban timing, server-side correlation windows, and whether a suppressed report is itself suspicious are all out of scope.
2. **Lixense counters not reproduced.** I did not reproduce 114 SVC sites, 561 VM call sites, 92 decoder variants, or the `sub_36D730` hex decoder at matching addresses in this build. I could not recover the `libanort` checksum VM `sub_E24BC` or self-kill `sub_ED584` at equivalent RVAs; I found the 64-region initialiser, the indexed byte-table layer, the SVC bank, and two literal `kill(getpid(), 9)` wrappers.
3. **`libanort` APK-file checksum (`sub_5B87C` in Lixense) and native v2 signing-block parser (`sub_851D8`).** They are present in Lixense's build; in this build I confirmed `fopen`/`fread`/`fstat` wrappers and the signature-intake export, but not the two routines at equivalent addresses. They may exist under different addresses or be folded into the indexed layer.
4. **Indexed string table contents.** I did not decode `FUN_0010f6a4(id)` in `libanort` or the `FUN_0038bdd0` family in `libanogs`. The Java class/method names registered by `JNI_OnLoad`, and the detection-name lists behind `libanort`, remain unknown.
5. **`tss_sdk_send_data_to_svr` wiring at runtime.** The string and the `libanogs` reporter functions exist; I did not capture the exact live sequence of the game callback.
6. **Role of the `.data` build delta.** I observed the `#T#E#R#S#I#G#START#` marker, the 4-byte token `0x6a-a0-4d-81` → `0x6b-09-14-2f`, and the rotated ~0x110-byte region byte-for-byte; I did not prove their semantics.
7. **`g_acf_array` / `g_aco_array` consumers and the 54/21 table entries.** The sizes and sections are exact; I did not trace the consumers.
8. **Which `AnoSDK*` exports the Java layer calls on this PC emulator build and in what order.** I have the static export inventory only.
9. **The meaning of the 32-hex constant `496f2b4b36fd098230244139b444d4ae`.** It appears twice in `libanort`; I list it as an artifact and do not interpret it.
10. **`libanogs` 2 orphan SVC instructions.** They sit outside recovered functions; they may be dead code, data, or literal pools. I observed no execution.
11. **`pc_environment/EMULATOR_TRANSLATION.md`'s translation-layer details** are a model of how x86 Windows BlueStacks runs an ARM guest, not a reverse-engineered dump of BlueStacks internals.

---

## 11. Ethics and Framing

I wrote this repo to **understand** the anti-cheat, not to defeat it.

- It does not ship a cheat, a trainer, an automation tool, any technique for altering or hiding from the anti-cheat, a signed APK, or a keystore.
- It does not ship Tencent/Garena binaries, `.so` files, APK splits, or Ghidra databases. Identity hashes are published so a reader can verify they have the same bytes; the bytes themselves stay out.
- It does not name third-party cheat products or operators. Where Lixense's public repo names a third-party panel, this repo refers only to "the prior analysis' third-party panel teardown" and does not reproduce names, domains, keys, or payload details.
- The only private strings referenced are plaintext constants that already ship inside the public game build (package name, official Free Fire endpoints, internal log formats). No device IDs, account IDs, HWIDs, tokens, or private-server URLs appear.
- Detector vocabulary that is quoted outside this notice (for example `ELF_HOOK_BRIDGE_stub3`, `inline_hook_opcode_dismatch`, `ms_hook_opcode`, `set_inline_hook_error`) is a **verbatim decompiled symbol or string literal** from the binary, cited so the evidence can be matched. It is never an instruction.
- If you are an anti-cheat engineer: this is a public teardown of your product's detection architecture, built from static analysis of a public client build. If you are a security researcher: every claim has a reproducer. If you are here to buy or build a cheat: the architecture section explains why in-process modification is the wrong shape, and this repo does not help with the right one.

---

## 12. Credits

- **[Lixense](https://github.com/Lixense/ff-ace-anticheat-analysis)** — the mobile-side ACE analysis this repo mirrors. The four proven ban causes, the boot-rail finding (`AnoSDKInit` freezing game boot when removed), the two-library handshake model, and the external-architecture framing all originate there. My `libanogs.so` static findings land on the same function structure; the diff table is in `pc_environment/COMPARISON_LIXENSE.md`.
- **Ghidra 12.2** (NSA) and **JDK 25** — headless decompilation and the post-scripts in `tools/`.
- **capstone 5** — Thumb disassembly in `tools/anort_exdis.py`.
- **The BlueStacks + Android ARM guest runtime** — the environment the binaries were extracted from.
- Prior arm64 ACE notes in the public domain (`msantiagodev/ACE-ANTICHEAT`) — useful for general ACE shape; every address here is from the armeabi-v7a bytes of this build.

No third-party cheat product, panel, seller, private server, or exploit brand is credited, named, or linked. If you recognize your own prior public work in the static findings, open an issue and it gets added.

---

## 13. Contact

Open an issue on this repository.

Include:

- the md5 of the `.so` you are comparing against;
- the note file and function address you are questioning;
- the `tools/` command or headless Ghidra line you ran;
- the exact byte range or decompile excerpt that disagrees.

This repo does not provide: cheat code, instructions for altering or hiding from ACE, signed APKs, key material, account recovery, or help with a ban. Questions about the detection architecture, the static evidence, or the reproducers are welcome. Do not paste account IDs, device IDs, HWIDs, tokens, or private-server URLs into issues.

---

## WHERE TO GO FROM HERE

- **Read the two identities first**: `analysis/libanogs/IDENTITY.txt`, `analysis/libanort/IDENTITY.txt`.
- **Start with the notes that carry the four proven causes**: `analysis/libanogs/notes/04_detection_targets.md`, `analysis/libanort/notes/05_kill_chain.md`, `analysis/libanort/notes/06_self_protection.md`.
- **Then read the PC-only delta**: `pc_environment/COMPARISON_LIXENSE.md`, `pc_environment/EMULATOR_TRANSLATION.md`, `pc_environment/EXTERNAL_THREAT_MODEL.md`.
- **If you want to verify a number**: `analysis/evidence/` has the raw output; `tools/` has the scripts; `§6` has the commands.
- **If you want to add `libanort`'s missing file checksum / v2 signing-block parser mapping, or decode the indexed string tables**: open an issue with your build's hashes and the address you found. That is the highest-value next work on the PC side.
- **If you are reading this because you want to modify the game process**: the four causes in `§7` explain why that shape is the one ACE is built to see. The bench does not ship help for it.

*Detection-architecture analysis only. No alteration technique is shipped in this repository.*

---

## Glossary

- **`.data`** — the writable, initialised ELF section that holds globals and build state; this build's `libanogs.so` `.data` delta against the stale copy is 259 bytes, including the `#T#E#R#S#I#G#START#` marker.
- **`.dynsym`** — the ELF dynamic symbol table; it lists exported and imported symbols and stores the value used as an RVA, such as `AnoSDKInit` at `0xe6e05`.
- **`.rodata`** — the read-only data section where plaintext strings and constant tables live; in `libanogs.so` it holds the report vocabulary quoted in `§7.2`.
- **`.text`** — the executable code section; the mapped bytes ACE compares against on-disk bytes during code-integrity checks.
- **checksum** — a deterministic number computed from a byte range to detect change; `libanogs.so` dispatches three checksum helpers over mapped module segments.
- **ELF** — Executable and Linkable Format, the file format of Android `.so` libraries; both ACE files in this repo are ARM `armeabi-v7a` ELFs.
- **flattening** — an obfuscation that replaces ordinary branches with a state machine over 32-bit keys and opaque arithmetic predicates, making the decompiled control flow look like a loop of switches.
- **Ghidra address** — the address Ghidra shows for a byte after importing a binary at a chosen base; in this repo the base is `0x10000`, so Ghidra address = ELF virtual address + `0x10000`.
- **JNI_OnLoad** — the native entry point Android calls when a Java layer loads a native library; both ACE libraries export one and return a JNI version or failure code.
- **kill** — the libc function that sends a signal to a process; `kill(pid, 9)` sends `SIGKILL` and is the self-termination call found in `libanort.so` and the `libanogs.so` boot chain.
- **MD5/SHA1** — hash algorithms used here only to identify the two binaries (for example `libanogs.so` md5 `9c191a8d3e38e8e49245db0529411378`); they are identifiers, not a security claim.
- **ptrace** — the Linux process-tracing system call used by debuggers; both ACE libraries import it, and `libanogs.so` has 19 call sites across 11 functions.
- **RVA** — relative virtual address, the offset of a symbol or byte from the ELF load base as stored in `.dynsym`; add `0x10000` to match the Ghidra addresses in this repo.
- **Sig Block 42** — the APK Signing Block magic (`APK Sig Block 42`) used by APK signature scheme v2; Lixense maps its parser at `sub_851D8` in the mobile `libanort.so`, while I mark that mapping as a gap in this PC build.
- **SVC** — the ARM supervisor-call instruction used to enter the kernel for a syscall; Ghidra finds 2 in `libanogs.so` and 109 in `libanort.so`.
